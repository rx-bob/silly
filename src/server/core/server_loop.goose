namespace silly;

import std;

import src.http2.session.connection;
import src.http2.session.drain.lifecycle;
import src.http2.session.driver;
import src.http2.session.upgrade.upgrade;
import src.http3.session.driver;
import src.observability.status.counters;
import src.observability.status.snapshot;
import src.policy.header_rewrite.header_rewrite;
import src.policy.throttle_response.throttle_h1;
import src.policy.throttle_response.throttle_h2;
import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.core.server_executor;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.core.server_poll;
import src.server.io.server_body;
import src.server.io.server_buffers;
import src.server.io.server_io;
import src.server.policy.server_request_errors;
import src.server.proxy_protocol.handshake;
import src.tunnel.connect.connect_dialer;
import src.tunnel.tunnel;
import src.tunnel.tunnel_io;
import src.tunnel.tunnel_slots;
import src.tunnel.tunnel_types;

struct ServerStorage {
    connections: Connection[:],
    input: u8[:],
    head: u8[:],
    body: u8[:],
    request: u8[:],
    staging: u8[:],
    fds: i32[:],
    interests: i32[:],
    events: i32[:],
    hooks: HookState&,
    informational: u8[:] = EMPTY_INFORMATIONAL_STORAGE,
    access_headers: HeaderField[:] = EMPTY_ACCESS_HEADER_STORAGE,
    access_header_slots: i64 = 0,
    service_cursor: i64 = 0,
    listener_cursor: i64 = 0,
    service_pending: bool = false,
    tunnel_poll_base: i64 = 0,
    tunnels: TunnelStorage = TunnelStorage {
    },
    http2: H2OwnerStorage = H2OwnerStorage {
    },
}

fn server_loop<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
        var draining = false;
        var active_listener = listener;
        var active_wake = wake;
        var h3_owner = http3::H3OwnerStorage {
        };
        while !draining || direct_h2_remaining(storage.connections) {
            if storage.hooks.failure != HookResult.Ok {
                return hook_server_result(storage.hooks);
            }
            prepare_poll(storage, active_listener, active_wake);
            register_http3_poll_fd(storage, h3_owner.udp_fd);
            let timeout = server_poll_timeout_with_h3(storage, options, h3_owner);
            let ready = silly_transport::poll(storage.fds, storage.interests, storage.events, timeout);
            if ready.status == silly_transport::IoStatus.Interrupted {
                continue;
            }
            if ready.status != silly_transport::IoStatus.Ready {
                return ServerResult {
                    ok: false,
                    error: ServerError.Poll,
                    message: "poll failed",
                    system_error: ready.error,
                };
            }
            let clock = silly_transport::monotonic_ms();
            if clock.status != silly_transport::IoStatus.Ready {
                return ServerResult {
                    ok: false,
                    error: ServerError.Clock,
                    message: "clock failed",
                    system_error: clock.error,
                };
            }
            connect_dialer_step(storage.tunnels.connect_dialer, storage.events, clock.count);
            if !draining && storage.events[1] != 0 {
                draining = true;
                active_listener.fd = -1;
                active_wake.fd = -1;
                begin_direct_drain(storage, driver, clock.count, O);
                status_tick(storage, options, clock.count, true);
                continue;
            }
            if options.http3_config != 0 {
                http3::h3_driver_loop_tick(h3_owner, options.http3_config, draining, clock.count);
            }
            let step = accept_listener_step(storage, options, listener, draining, clock.count);
            if !step.ok {
                return step;
            }
            status_tick(storage, options, clock.count, draining);
            service_connections(storage, options, clock.count, driver, H, E, O);
        }
        return ServerResult {
            ok: true,
            ..
        };
    }

fn direct_h2_remaining(connections: Connection[:]) -> bool {
    for &connection in connections {
        if connection.h2_active && connection.phase != ConnectionPhase.Free {
            return true;
        }
    }
    return false;
}

fn begin_direct_drain<D, O>(storage: ServerStorage&, driver: D&, now: i64) {
    connect_dialer_cancel_all(storage.tunnels.connect_dialer);
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        if connection.phase == ConnectionPhase.Free {
            continue;
        }
        connection.draining = true;
        if connection.h2_active {
            h2_begin_drain(storage.http2, storage.http2.connections[index], now);
        } else if connection.h2_upgrading {
            h2_close_connection(storage.http2, connection, driver, storage.hooks, O);
        } else if connection.phase == ConnectionPhase.Tunnel {
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            tunnel_close_connection(storage.tunnels, connection);
        } else {
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            release_connection(connection);
        }
    }
}

fn service_connections<D, H, E, O>(storage: ServerStorage&, options: ServerOptions, now: i64, driver: D&) {
    let start = storage.service_cursor;
    var serviced = 0;
    storage.service_pending = false;
    storage.http2.dispatches_left = options.dispatches_per_turn;
    for offset in storage.connections.len {
        if storage.hooks.failure != HookResult.Ok {
            return;
        }
        let index = (start + offset) % storage.connections.len;
        let connection .= storage.connections[index];
        h2_reap_stale(storage.http2, connection, index, driver, storage.hooks, O);
        if connection.phase == ConnectionPhase.Free {
            continue;
        }
        storage.events[index + 2] = owner_ready_event(connection, storage.events[index + 2]);
        sync_connection_phase(connection, now);
        let expired = connection_expired(storage, options, index, now);
        let tls_wait = connection.tls_session != 0 && connection.tls_operation != 0
            && connection.tls_want != 0 && !(connection.tls_operation == 1
            && connection.tls_want == silly_transport::READ
            && (connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Continue
            || executing_interim_write_interest(connection) != 0 || connection.h2_active));
        let event_mask = if tls_wait {
            connection.tls_want | silly_transport::ERROR | silly_transport::CLOSED
        } else {
            silly_transport::READ | silly_transport::WRITE | silly_transport::ERROR | silly_transport::CLOSED
        };
        let throttle_due = h1_throttle_due(storage.hooks, connection, now)
            || (connection.h2_active
            && h2_throttle_session_due(storage.http2, storage.http2.connections[index],
            storage.hooks.throttle_h2, now));
        if !expired && (storage.events[index + 2] & event_mask) == 0 && !tunnel_ready_event(storage, index)
            && !owner_input_pending(storage, index) && !throttle_due {
                continue;
        }
        if serviced >= options.dispatches_per_turn {
            storage.service_pending = true;
            return;
        }
        service_connection(storage, options, now, driver, index, H, E, O);
        serviced += 1;
        storage.service_cursor = (index + 1) % storage.connections.len;
    }
}

fn handle_tls_write_disconnect<D, O>(storage: ServerStorage&, options: ServerOptions, driver: D&,
    connection: Connection&, events: i32) -> bool {
        if connection.tls_operation != 2 || (events & (silly_transport::CLOSED | silly_transport::ERROR)) == 0 {
            return false;
        }
        if connection.h2_active {
            h2_close_connection(storage.http2, connection, driver, storage.hooks, O);
            return true;
        }
        if connection.completion_pending {
            report_request_failure(connection, error_destination(options), "write_error", false,
                connection.completion.status, RequestFailureCodes {
                });
        }
        finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
        release_connection(connection);
        return true;
    }

fn service_connection<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    now: i64, driver: D&, index: i64, server_work: bool = false) {
        let connection .= storage.connections[index];
        connection.slot = index;
        connection.turn_ms = now;
        if server_connection_timeout_with_work(storage, options, index, now, server_work) != TimeoutKind.None {
            service_connection_timeout(storage, options, now, driver, index, E, O);
            return;
        }
        let events = storage.events[index + 2];
        if handle_tls_write_disconnect(storage, options, driver, connection, events, O) {
            return;
        }
        let buffers = connection_buffers(storage, options, index, header_rewrite_view(driver));
        tls_observe_ready(connection, connection.poll_generation, events);
        if connection.phase == ConnectionPhase.Closing {
            drive_tls_close(connection);
            return;
        }
        if connection.phase == ConnectionPhase.ProxyHeader {
            if !service_proxy_header(storage, options, index, buffers.staging, now) {
                return;
            }
            if connection.phase == ConnectionPhase.Handshake {
                service_tls_handshake(connection, now, error_destination(options));
                status_tls(storage.hooks, connection);
                return;
            }
            if connection.staged_bytes == 0 {
                return;
            }
        }
        if connection.phase == ConnectionPhase.Handshake {
            service_tls_handshake(connection, now, error_destination(options));
            status_tls(storage.hooks, connection);
            return;
        }
        if connection.phase == ConnectionPhase.Tunnel {
            service_tunnel_connection(storage, options, now, driver, index, O);
            return;
        }
        if service_protocol_connection(storage, options, now, driver, index, buffers, H, E, O) {
            return;
        }
        if connection.phase == ConnectionPhase.Executing {
            if executing_interim_write_interest(connection) & events != 0 {
                let interim = write_pending_informational(connection, options.work_bytes_per_turn);
                if interim.count > 0 {
                    connection.active_ms = now;
                }
                if interim.status == WireStatus.Failed || interim.status == WireStatus.InvalidState {
                    finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
                    release_connection(connection);
                }
                return;
            }
            read_executing(connection, buffers.staging, events, options.work_bytes_per_turn,
                error_destination(options));
            if connection.phase == ConnectionPhase.Free {
                finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            }
            return;
        }
        if connection.tls_operation == 1 && connection.tls_want == silly_transport::WRITE
            && (connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Continue) {
                read_executing(connection, buffers.staging, events, options.work_bytes_per_turn,
                    error_destination(options));
                return;
        }
        service_connection_http(storage, options, now, driver, index, buffers, H, E, O);
    }

fn service_protocol_connection<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    now: i64, driver: D&, index: i64, buffers: ConnectionBuffers) -> bool {
        let connection .= storage.connections[index];
        let events = storage.events[index + 2];
        if connection.h2_upgrading {
            var turn = H2Turn {
                options: options,
                hooks: storage.hooks,
                staging: buffers.staging,
                events: events,
                now: now,
            };
            h2c_progress(storage.http2, connection, turn, driver, H, E, O);
            return true;
        }
        if connection.h2_detecting {
            h2_detect_preface(storage.http2, connection, buffers.staging, driver, storage.hooks, now, O);
            return true;
        }
        if connection.h2_active {
            var turn = H2Turn {
                options: options,
                hooks: storage.hooks,
                staging: buffers.staging,
                events: events,
                now: now,
                tunnel_events: storage.events[tunnel_poll_base(storage)..],
            };
            capture_tls_telemetry(storage.hooks, connection, driver_access_plan(driver).fields);
            service_h2_connection(storage.http2, connection, turn, driver, H, E, O);
            return true;
        }
        return false;
    }

fn service_connection_timeout<D, E, O>(storage: ServerStorage&, options: ServerOptions, now: i64,
    driver: D&, index: i64) {
        let connection .= storage.connections[index];
        if connection.phase != ConnectionPhase.ProxyHeader
            && (connection.h2_active || connection.h2_detecting || connection.h2_upgrading) {
                service_h2_timeout(storage, options, now, driver, index, O);
                return;
        }
        if connection.phase == ConnectionPhase.Closing {
            release_connection(connection);
            return;
        }
        if connection.phase == ConnectionPhase.Tunnel {
            tunnel_close_connection(storage.tunnels, connection);
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            return;
        }
        if connection.phase == ConnectionPhase.Handshake || connection.phase == ConnectionPhase.ProxyHeader {
            status_failed_handshake(storage.hooks.status_source);
        }
        connection.completion.timeout = connection_timeout(connection, options, now);
        let bufs = connection_buffers(storage, options, index, header_rewrite_view(driver));
        request_timeout(connection, bufs, options, E);
        if connection.phase == ConnectionPhase.Free {
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
        }
        connection.active_ms = now;
        sync_connection_phase(connection, now);
        return;
    }

fn service_h2_timeout<D, O>(storage: ServerStorage&, options: ServerOptions, now: i64,
    driver: D&, index: i64) {
        let connection .= storage.connections[index];
        if connection.h2_active && server_connection_timeout(storage, options, index, now) == TimeoutKind.Idle {
            let session .= storage.http2.connections[index];
            if !session.failed && h2_offer_empty(session.offer) && session.control_count == 0
                && session.output_continuation.slot < 0 && connection.tls_operation == 0 {
                    h2_fail(session, 0);
                    var turn = H2Turn {
                        options: options,
                        hooks: storage.hooks,
                        now: now,
                        ..
                    };
                    h2_write_ready(storage.http2, session, connection, turn, driver, O);
            }
        }
        h2_close_connection(storage.http2, connection, driver, storage.hooks, O);
    }

fn service_connection_http<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    now: i64, driver: D&, index: i64, buffers: ConnectionBuffers) {
        let connection .= storage.connections[index];
        let input_before = connection.input_bytes;
        let received_before = connection.received_bytes;
        let staged_before = connection.staged_read;
        let output_before = connection.head_sent + connection.body_sent + connection.informational.sent;
        let phase_before = connection.phase;
        if connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody {
            read_connection(connection, buffers, options, driver, storage.http2, H, E, O);
        } else {
            write_connection_observed(connection, buffers.head, buffers.body, options.work_bytes_per_turn,
                driver, storage.hooks, O);
        }
        if connection.phase == ConnectionPhase.Free {
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
        }
        if connection.received_bytes != received_before || connection.staged_read != staged_before
            || connection.head_sent + connection.body_sent + connection.informational.sent != output_before
            || connection.phase != phase_before {
                connection.active_ms = now;
        }
        if phase_before == ConnectionPhase.Reading && input_before == 0 && connection.input_bytes > 0 {
            connection.phase_started_ms = now;
        }
        sync_connection_phase(connection, now);
    }

fn service_tls_handshake(connection: Connection&, now: i64, logger: const quill::Logger&) {
    service_tls_handshake(connection, now, DiagnosticDestination {
        logger: logger,
    });
}

fn service_tls_handshake(connection: Connection&, now: i64, destination: DiagnosticDestination) {
    let raw = silly_transport::silly_native_tls_handshake(connection.tls_provider, connection.tls_session);
    let result = tls_result(connection, raw);
    if result.status == silly_transport::IoStatus.Ready {
        let protocol = silly_transport::silly_native_tls_protocol(connection.tls_provider,
            connection.tls_session);
        connection.tls_protocol = protocol & silly_transport::TLS_PROTOCOL_MASK;
        connection.tls_scope_guard = (protocol & silly_transport::TLS_SCOPE_GUARD_BIT) != 0;
        if connection.tls_protocol == silly_transport::TLS_PROTOCOL_HTTP2 {
            if !connection.h2_allowed {
                release_connection(connection);
                return;
            }
            connection.h2_detecting = true;
        }
        connection.phase = ConnectionPhase.Reading;
        connection.active_ms = now;
        sync_connection_phase(connection, now);
    } else if result.status != silly_transport::IoStatus.WouldBlock {
        handshake_failure(destination, if result.status == silly_transport::IoStatus.Closed {
            "closed"
        } else {
            "transport"
        }, raw);
        release_connection(connection);
    }
}

fn handshake_failure(logger: const quill::Logger&, cause: const u8[:], code: i64) {
    handshake_failure(DiagnosticDestination {
        logger: logger,
    }, cause, code);
}

fn handshake_failure(destination: DiagnosticDestination, cause: const u8[:], code: i64) {
    let logger = destination.logger;
    let creation_failed = cause == "session_create";
    let level = if creation_failed {
        quill::ERROR
    } else {
        quill::WARN
    };
    guard quill::enabled(logger, level) else {
        return;
    }
    var event = quill::Ev {
        fmt: logger.cfg.format,
        color: logger.use_color,
        body: [],
    };
    event.text("phase", "handshake");
    event.text("reason", cause);
    event.text("cause", cause);
    if !creation_failed && code != 0 {
        event.int("transport_code", code);
    }
    deliver_server_diagnostic(destination, level, "tls handshake failed", event.body);
}

fn connection_expired(storage: ServerStorage&, options: ServerOptions, index: i64, now: i64) -> bool {
    return server_connection_timeout(storage, options, index, now) != TimeoutKind.None;
}

fn tunnel_ready_event(storage: ServerStorage&, index: i64) -> bool {
    let connection .= storage.connections[index];
    if connection.h2_active {
        let session .= storage.http2.connections[index];
        for key in session.live_keys {
            if !h2_stream_current(storage.http2.streams, key) {
                continue;
            }
            let stream .= storage.http2.streams.slots[key.slot];
            if stream.mode == H2StreamMode.Tunnel && stream.tunnel_index >= 0
                && stream.tunnel_index < storage.tunnels.slots.len {
                    if storage.events[tunnel_poll_base(storage) + stream.tunnel_index] != 0 {
                        return true;
                    }
            }
        }
        return false;
    }
    if connection.phase != ConnectionPhase.Tunnel {
        return false;
    }
    let slot = connection.tunnel_slot;
    if slot < 0 || slot >= storage.tunnels.slots.len {
        return false;
    }
    return storage.events[tunnel_poll_base(storage) + slot] != 0;
}
