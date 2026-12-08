namespace silly;

import std;

import src.http2.session.connection;
import src.http2.session.drain.lifecycle;
import src.http2.session.driver;
import src.http2.session.upgrade.upgrade;
import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.core.server_executor;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.core.server_poll;
import src.server.io.server_body;
import src.server.io.server_io;
import src.server.policy.server_request_errors;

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
    service_pending: bool = false,
    http2: H2OwnerStorage = H2OwnerStorage {
    },
}

fn server_loop<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
    var draining = false;
    var active_listener = listener;
    var active_wake = wake;
    while !draining || direct_h2_remaining(storage.connections) {
        if storage.hooks.failure != HookResult.Ok {
            return hook_server_result(storage.hooks);
        }
        prepare_poll(storage, active_listener, active_wake);
        let timeout = server_poll_timeout(storage, options);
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
        if !draining && storage.events[1] != 0 {
            draining = true;
            active_listener.fd = -1;
            active_wake.fd = -1;
            begin_direct_drain(storage, driver, clock.count, O);
            continue;
        }
        if !draining && (storage.events[0] & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
            return ServerResult {
                ok: false,
                error: ServerError.Listen,
                message: "listener failed",
                ..
            };
        }
        if !draining && (storage.events[0] & silly_transport::READ) != 0 {
            let accepted = accept_connections(storage.connections, listener, options, clock.count);
            if accepted.status != silly_transport::IoStatus.Ready
                && accepted.status != silly_transport::IoStatus.WouldBlock
                && accepted.status != silly_transport::IoStatus.Interrupted {
                return ServerResult {
                    ok: false,
                    error: ServerError.Accept,
                    message: "accept failed",
                    system_error: accepted.error,
                };
            }
        }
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
        } else {
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            release_connection(connection);
        }
    }
}

fn handshake_slot_available(connections: Connection[:], limit: i64) -> bool {
    var used: i64 = 0;
    for &connection in connections {
        if connection.phase == ConnectionPhase.Handshake {
            used += 1;
        }
    }
    return used < limit;
}

fn accept_connections(connections: Connection[:], listener: silly_transport::Descriptor,
    options: ServerOptions, now: i64) -> silly_transport::IoResult {
    let provider = server_tls_provider(options);
    for attempt in options.accepts_per_turn {
        let index = available_connection(connections);
        if index < 0 {
            return silly_transport::IoResult {
                status: silly_transport::IoStatus.Ready,
                ..
            };
        }
        let result = silly_transport::accept(listener);
        if result.status != silly_transport::IoStatus.Ready {
            return silly_transport::IoResult {
                status: result.status,
                error: result.error,
                ..
            };
        }
        if provider != 0 && !handshake_slot_available(connections, options.handshakes_max) {
            handshake_failure(error_destination(options), "capacity", 0);
            var excess = result.descriptor;
            silly_transport::close(excess);
            continue;
        }
        let generation = connections[index].generation + 1;
        var session: i64 = 0;
        if provider != 0 {
            session = silly_transport::silly_native_tls_create(provider, options.tls_context,
                result.descriptor.fd);
            if session == 0 {
                handshake_failure(error_destination(options), "session_create", 0);
                var failed = result.descriptor;
                silly_transport::close(failed);
                continue;
            }
        }
        connections[index] = Connection {
            accepted_ms: now,
            h2_allowed: h2_listener(options.protocols),
            allow_h2c_upgrade: protocol_allow_h2c_upgrade(options.protocols),
            h2_detecting: h2_listener(options.protocols) && session == 0,
            http2_limits: protocol_http2_limits(options.protocols),
            tls_provider: provider,
            tls_session: session,
            socket: result.descriptor,
            generation: generation,
            phase: if session == 0 {
                ConnectionPhase.Reading
            } else {
                ConnectionPhase.Handshake
            },
            active_ms: now,
            ..
        };
    }
    return silly_transport::IoResult {
        status: silly_transport::IoStatus.Ready,
        ..
    };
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
        if !expired && (storage.events[index + 2] & event_mask) == 0 && !owner_input_pending(storage, index) {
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

fn service_connection<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    now: i64, driver: D&, index: i64, server_work: bool = false) {
    let connection .= storage.connections[index];
    connection.slot = index;
    if server_connection_timeout_with_work(storage, options, index, now, server_work) != TimeoutKind.None {
        service_connection_timeout(storage, options, now, driver, index, E, O);
        return;
    }
    let events = storage.events[index + 2];
    if connection.tls_operation == 2 && (events & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
        if connection.h2_active {
            h2_close_connection(storage.http2, connection, driver, storage.hooks, O);
            return;
        }
        if connection.completion_pending {
            report_request_failure(connection, error_destination(options), "write_error", false,
                connection.completion.status, RequestFailureCodes {
                });
        }
        finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
        release_connection(connection);
        return;
    }
    let buffers = connection_buffers(storage, options, index);
    tls_observe_ready(connection, connection.poll_generation, events);
    if connection.phase == ConnectionPhase.Closing {
        drive_tls_close(connection);
        return;
    }
    if connection.phase == ConnectionPhase.Handshake {
        service_tls_handshake(connection, now, error_destination(options));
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
        };
        service_h2_connection(storage.http2, connection, turn, driver, H, E, O);
        return true;
    }
    return false;
}

fn service_connection_timeout<D, E, O>(storage: ServerStorage&, options: ServerOptions, now: i64,
    driver: D&, index: i64) {
    let connection .= storage.connections[index];
    if connection.h2_active || connection.h2_detecting || connection.h2_upgrading {
        service_h2_timeout(storage, options, now, driver, index, O);
        return;
    }
    if connection.phase == ConnectionPhase.Closing {
        release_connection(connection);
        return;
    }
    connection.completion.timeout = connection_timeout(connection, options, now);
    request_timeout(connection, connection_buffers(storage, options, index), options, E);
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
            logger: logger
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
            logger: logger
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
    guard quill::enabled(logger, level)else {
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

fn connection_buffers(storage: ServerStorage&, options: ServerOptions, index: i64) -> ConnectionBuffers {
    let input_start = index * options.limits.head_bytes_max;
    let head_start = index * options.response_head_bytes_max;
    let body_start = index * options.limits.output_bytes_max;
    let request_start = index * options.limits.body_bytes_max;
    let staging_start = index * server_read_bytes(options);
    let access_start = index * storage.access_header_slots;
    return ConnectionBuffers {
        input: storage.input[input_start..input_start + options.limits.head_bytes_max],
        head: storage.head[head_start..head_start + options.response_head_bytes_max],
        body: storage.body[body_start..body_start + options.limits.output_bytes_max],
        request: storage.request[request_start..request_start + options.limits.body_bytes_max],
        staging: storage.staging[staging_start..staging_start + server_read_bytes(options)],
        hooks: storage.hooks,
        informational: storage.informational[min(storage.informational.len, index * server_h1_informational_capacity(options))..min(storage.informational.len, (index + 1) * server_h1_informational_capacity(options))],
        access_headers: storage.access_headers[access_start..access_start + storage.access_header_slots],
    };
}

fn connection_expired(storage: ServerStorage&, options: ServerOptions, index: i64, now: i64) -> bool {
    return server_connection_timeout(storage, options, index, now) != TimeoutKind.None;
}
