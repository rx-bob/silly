namespace silly;

import std;

import src.observability.status.counters;
import src.observability.status.snapshot;
import src.runtime.core.runtime_control;
import src.runtime.lifecycle.lifecycle_types;
import src.runtime.worker.worker_drain;
import src.runtime.worker.worker_executor;
import src.runtime.worker.worker_message;
import src.server.connection.server_errors;

fn run_worker_state<Tag, D, E, H, O>(options: ServerOptions,
    wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
    var owned_wake = wake;
    if !valid_server_options(options) || wake.fd < 0 {
        silly_transport::close(owned_wake);
        return ServerResult {
            ok: false,
            error: ServerError.InvalidOptions,
            stage: ServerStage.Startup,
            message: "invalid worker options",
            ..
        };
    }
    var hooks = HookState {
    };
    observe_server(driver, hooks, ServerEvent.Start, O);
    if hooks.failure != HookResult.Ok {
        observe_server(driver, hooks, ServerEvent.Stop, O);
        silly_transport::close(owned_wake);
        return hook_server_result(hooks);
    }
    fn drive_loop(storage: ServerStorage&, settings: ServerOptions, unused: silly_transport::Descriptor,
        control: silly_transport::Descriptor, state: D&) -> ServerResult {
        return worker_loop<Tag>(storage, settings, control, state, E, H, O);
    }
    return run_server_storage_loop(options, silly_transport::Descriptor {
        }, owned_wake, driver, hooks, E, H, O, drive_loop);
}

fn worker_loop<Tag, D, E, H, O>(storage: ServerStorage&, options: ServerOptions,
    wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
    while true {
        if storage.hooks.failure != HookResult.Ok {
            return hook_server_result(storage.hooks);
        }
        let clock = silly_transport::monotonic_ms();
        if clock.status != silly_transport::IoStatus.Ready {
            return worker_io_failure(ServerError.Clock, clock);
        }
        let stage = worker_control_stage(storage, driver, clock.count, O);
        status_tick(storage, options, clock.count, stage == 1);
        let stop, stopping = qpoll<WorkerStop<Tag>>();
        if stage >= 2 || stage < 0 || (stage == 1 && worker_connections_empty(storage.connections))
            || (stopping && stage == 0) {
            return ServerResult {
                ok: true,
                ..
            };
        }

        let notification = silly_transport::drain_wake(wake);
        if notification.status == silly_transport::IoStatus.Closed {
            return ServerResult {
                ok: true,
                ..
            };
        }
        if notification.status != silly_transport::IoStatus.Ready
            && notification.status != silly_transport::IoStatus.WouldBlock
            && notification.status != silly_transport::IoStatus.Interrupted {
            return worker_io_failure(ServerError.Wake, notification);
        }
        let completed = drain_executor_results<Tag>(storage, options, driver, clock.count, E);
        expire_worker_h2_executions(storage, options, driver, clock.count, E);
        let exhausted = drain_worker_tls_accepts<Tag>(storage.connections, options, clock.count,
            driver_control_epoch(driver), storage.hooks.status_source);
        prepare_poll(storage, silly_transport::Descriptor {
            }, wake);
        let timeout = if exhausted || completed {
            0
        } else {
            server_poll_deadline(storage, options, clock.count)
        };
        let ready = silly_transport::poll(storage.fds, storage.interests, storage.events, timeout);
        if ready.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        if ready.status != silly_transport::IoStatus.Ready {
            return worker_io_failure(ServerError.Poll, ready);
        }
        let now = silly_transport::monotonic_ms();
        if now.status != silly_transport::IoStatus.Ready {
            return worker_io_failure(ServerError.Clock, now);
        }

        let current = worker_control_stage(storage, driver, now.count, O);
        if current >= 2 || current < 0 {
            continue;
        }
        status_tick(storage, options, now.count, current == 1);
        service_connections(storage, options, now.count, driver, H, E, O);
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn drain_worker_accepts<Tag>(connections: Connection[:], budget: i64, now: i64, epoch: i64 = 0) -> bool {
    var options = ServerOptions {
    };
    options.accepts_per_turn = budget;
    return drain_worker_tls_accepts<Tag>(connections, options, now, epoch);
}

fn drain_worker_tls_accepts<Tag>(connections: Connection[:], options: ServerOptions,
    now: i64, epoch: i64 = 0, status: StatusSource? = null) -> bool {
    for attempt in options.accepts_per_turn {
        let message, present = qpoll<AcceptMessage<Tag>>();
        if !present {
            return false;
        }
        var socket = silly_transport::Descriptor {
            fd: message.fd,
        };
        let index = available_connection(connections);
        if index < 0 || runtime_control_stage(epoch) != 0 || message.listener_id < 0 || message.listener_id >= 4 {
            silly_transport::close(socket);
            continue;
        }
        let provider = options.listener_tls_provider[message.listener_id];
        let proxy_enabled = listener_proxy_protocol_enabled(options, message.listener_id);
        var session: i64 = 0;
        let accepted = if message.accepted_ms < 0 {
            now
        } else {
            message.accepted_ms
        };
        if (provider != 0 || proxy_enabled) && timeout_elapsed(now, accepted, options.handshake_timeout_ms) {
            status_failed_handshake(status);
            handshake_failure(error_destination(options), "timeout", 0);
            silly_transport::close(socket);
            continue;
        }
        if (provider != 0 || proxy_enabled) && !handshake_slot_available(connections, options.handshakes_max) {
            status_failed_handshake(status);
            handshake_failure(error_destination(options), "capacity", 0);
            silly_transport::close(socket);
            continue;
        }
        if provider != 0 && !proxy_enabled {
            session = silly_transport::create_tls_session(provider,
                options.listener_tls_context[message.listener_id], socket.fd);
            if session == 0 {
                status_failed_handshake(status);
                handshake_failure(error_destination(options), "session_create", 0);
                silly_transport::close(socket);
                continue;
            }
        }
        admit_worker_connection(connections[index], options, socket, WorkerAcceptFacts {
                listener_id: message.listener_id,
                provider: provider,
                session: session,
                proxy_enabled: proxy_enabled,
                accepted: accepted,
                now: now,
            });
        if !proxy_enabled && session == 0 {
            status_plain_setup(status, accepted);
        }
    }
    return true;
}

struct WorkerAcceptFacts {
    listener_id: i64,
    provider: i64,
    session: i64,
    proxy_enabled: bool,
    accepted: i64,
    now: i64,
}

fn admit_worker_connection(connection: Connection&, options: ServerOptions,
    socket: silly_transport::Descriptor, accept: WorkerAcceptFacts) {
    let session = accept.session;
    let generation = connection.generation + 1;
    let timing = connection.timing;
    reset_timing(timing);
    let phase = if accept.proxy_enabled {
        ConnectionPhase.ProxyHeader
    } else if session == 0 {
        ConnectionPhase.Reading
    } else {
        ConnectionPhase.Handshake
    };
    connection = Connection {
        listener_id: accept.listener_id,
        accepted_ms: accept.accepted,
        h2_allowed: h2_listener(options.listener_protocols[accept.listener_id]),
        allow_h2c_upgrade: protocol_allow_h2c_upgrade(options.listener_protocols[accept.listener_id]),
        h2_detecting: h2_listener(options.listener_protocols[accept.listener_id]) && accept.provider == 0,
        http2_limits: protocol_http2_limits(options.listener_protocols[accept.listener_id]),
        tls_provider: accept.provider,
        tls_session: session,
        socket: socket,
        generation: generation,
        phase: phase,
        active_ms: accept.now,
        phase_started_ms: accept.now,
        ..
    };
    connection.timing = timing;
}

fn worker_io_failure(error: ServerError, io: silly_transport::IoResult) -> ServerResult {
    return ServerResult {
        ok: false,
        error: error,
        message: "worker transport failed",
        system_error: io.error,
        ..
    };
}
