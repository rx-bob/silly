namespace silly;

import std;

import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.core.server_executor;
import src.server.core.server_observer;
import src.server.core.server_options;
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
    access_headers: HeaderField[:] = empty_access_header_storage,
    access_header_slots: i64 = 0,
    service_cursor: i64 = 0,
    service_pending: bool = false,
}

fn server_loop<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
    var running = true;
    while running {
        if storage.hooks.failure != HookResult.Ok {
            return hook_server_result(storage.hooks);
        }
        prepare_poll(storage, listener, wake);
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
        if storage.events[1] != 0 {
            running = false;
            continue;
        }
        if (storage.events[0] & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
            return ServerResult {
                ok: false,
                error: ServerError.Listen,
                message: "listener failed",
                ..
            };
        }
        if (storage.events[0] & silly_transport::READ) != 0 {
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

fn prepare_poll(storage: ServerStorage&, listener: silly_transport::Descriptor, wake: silly_transport::Descriptor) {
    storage.fds[0] = listener.fd;
    storage.interests[0] = if available_connection(storage.connections) >= 0 {
        silly_transport::READ
    } else {
        0
    };
    storage.fds[1] = wake.fd;
    storage.interests[1] = silly_transport::READ;
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        connection.poll_generation = connection.generation;
        storage.fds[index + 2] = connection.socket.fd;
        storage.interests[index + 2] = match connection.phase {
            Free => {
                0
            },
            Handshake => {
                if connection.tls_want != 0 {
                    connection.tls_want
                } else {
                    silly_transport::READ
                }
            },
            Closing => {
                if connection.tls_want != 0 {
                    connection.tls_want
                } else {
                    silly_transport::WRITE
                }
            },
            Reading => {
                silly_transport::READ
            },
            ReadingBody => {
                silly_transport::READ
            },
            Continue => {
                silly_transport::WRITE
            },
            Writing => {
                silly_transport::WRITE
            },
            Executing => {
                if connection.staged_bytes - connection.staged_read < storage.staging.len / storage.connections.len {
                    silly_transport::READ
                } else {
                    0
                }
            },
        };
        if connection.tls_session != 0 && connection.tls_want != 0
            && !(connection.tls_operation == 1 && connection.tls_want == silly_transport::READ
            && (connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Continue)) {
            storage.interests[index + 2] = connection.tls_want;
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
        if options.tls_provider != 0 && !handshake_slot_available(connections, options.handshakes_max) {
            handshake_failure(error_destination(options), "capacity", 0);
            var excess = result.descriptor;
            silly_transport::close(excess);
            continue;
        }
        let generation = connections[index].generation + 1;
        var session: i64 = 0;
        if options.tls_provider != 0 {
            session = silly_transport::silly_native_tls_create(options.tls_provider, options.tls_context,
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
            tls_provider: options.tls_provider,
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
    for offset in storage.connections.len {
        if storage.hooks.failure != HookResult.Ok {
            return;
        }
        let index = (start + offset) % storage.connections.len;
        let connection .= storage.connections[index];
        if connection.phase == ConnectionPhase.Free {
            continue;
        }
        storage.events[index + 2] = owner_ready_event(connection, storage.events[index + 2]);
        sync_connection_phase(connection, now);
        let expired = connection_expired(connection, options, now);
        let tls_wait = connection.tls_session != 0 && connection.tls_operation != 0
            && connection.tls_want != 0 && !(connection.tls_operation == 1
            && connection.tls_want == silly_transport::READ
            && (connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Continue));
        let event_mask = if tls_wait {
            connection.tls_want | silly_transport::ERROR | silly_transport::CLOSED
        } else {
            silly_transport::READ | silly_transport::WRITE | silly_transport::ERROR | silly_transport::CLOSED
        };
        if !expired && (storage.events[index + 2] & event_mask) == 0 && !input_pending(connection) {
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
    now: i64, driver: D&, index: i64) {
    let connection .= storage.connections[index];
    connection.slot = index;
    if connection_expired(connection, options, now) {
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
    let events = storage.events[index + 2];
    if connection.tls_operation == 2 && (events & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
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
    if connection.phase == ConnectionPhase.Executing {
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

fn service_connection_http<D, H, E, O>(storage: ServerStorage&, options: ServerOptions,
    now: i64, driver: D&, index: i64, buffers: ConnectionBuffers) {
    let connection .= storage.connections[index];
    let input_before = connection.input_bytes;
    let received_before = connection.received_bytes;
    let staged_before = connection.staged_read;
    let output_before = connection.head_sent + connection.body_sent;
    let phase_before = connection.phase;
    if connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody {
        read_connection(connection, buffers, options, driver, H, E, O);
    } else {
        write_connection_observed(connection, buffers.head, buffers.body, options.work_bytes_per_turn,
            driver, storage.hooks, O);
    }
    if connection.phase == ConnectionPhase.Free {
        finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
    }
    if connection.received_bytes != received_before || connection.staged_read != staged_before
        || connection.head_sent + connection.body_sent != output_before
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
        connection.tls_protocol = silly_transport::silly_native_tls_protocol(connection.tls_provider,
            connection.tls_session);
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
    if cause == "session_create" {
        guard quill::enabled(logger, quill::ERROR)else {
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
        deliver_server_diagnostic(destination, quill::ERROR, "tls handshake failed", event.body);
        return;
    }
    guard quill::enabled(logger, quill::WARN)else {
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
    if code != 0 {
        event.int("transport_code", code);
    }
    deliver_server_diagnostic(destination, quill::WARN, "tls handshake failed", event.body);
}

fn input_pending(connection: Connection&) -> bool {
    return (connection.tls_session != 0 && connection.tls_want == 0
        && (connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody)
        && silly_transport::silly_native_tls_pending(connection.tls_provider, connection.tls_session) > 0)
        || connection.stream_dispatch_pending && connection.phase == ConnectionPhase.ReadingBody
        || ((connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody)
        && connection.staged_read < connection.staged_bytes);
}

fn server_poll_timeout(storage: ServerStorage, options: ServerOptions) -> i32 {
    let clock = silly_transport::monotonic_ms();
    if clock.status != silly_transport::IoStatus.Ready {
        return 0;
    }
    return server_poll_deadline(storage, options, clock.count);
}

fn server_poll_deadline(storage: ServerStorage, options: ServerOptions, now: i64) -> i32 {
    if storage.service_pending {
        return 0;
    }
    var timeout: i64 = options.poll_timeout_ms;
    for &connection in storage.connections {
        if connection.phase == ConnectionPhase.Free {
            continue;
        }
        if input_pending(connection) || now < connection.active_ms {
            return 0;
        }
        timeout = min(timeout, connection_wait_ms(connection, options, now));
    }
    return timeout as i32;
}

fn connection_buffers(storage: ServerStorage, options: ServerOptions, index: i64) -> ConnectionBuffers {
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
        access_headers: storage.access_headers[access_start..access_start + storage.access_header_slots],
    };
}

fn connection_expired(connection: Connection&, options: ServerOptions, now: i64) -> bool {
    return connection_timeout(connection, options, now) != TimeoutKind.None;
}

fn owner_ready_event(connection: Connection&, events: i32) -> i32 {
    return if connection.phase != ConnectionPhase.Free && connection.poll_generation == connection.generation {
        events
    } else {
        0
    };
}
