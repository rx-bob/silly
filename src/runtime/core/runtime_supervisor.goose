namespace silly;

import std;

import src.observability.status.counters;
import src.observability.status.publication;
import src.runtime.core.runtime;
import src.runtime.core.runtime_executor;
import src.runtime.core.runtime_mailbox;
import src.runtime.core.runtime_monitor;
import src.runtime.execution.executor_types;
import src.runtime.shutdown.shutdown_types;
import src.runtime.shutdown.signals;
import src.runtime.worker.work_message;
import src.runtime.worker.worker_message;
import src.runtime.worker.worker_options;
import src.server.connection.server_errors;

fn runtime_supervise(options: RuntimeOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, handle: ShutdownHandle&) -> ServerResult {
    var fds: i32[6] = [-1; 6];
    var interests: i32[6] = [0; 6];
    var events: i32[6] = [0; 6];
    for index in listeners.len {
        fds[index] = listeners[index].fd;
    }
    fds[4] = wake.fd;
    fds[5] = handle.reports_reader.fd;
    interests[4] = silly_transport::READ;
    interests[5] = silly_transport::READ;
    var cursor = RuntimeAcceptCursor {
    };
    var status_resolved = false;
    while true {
        silly_transport::drain_wake(handle.reports_reader);
        let health = runtime_check_reports(handle.workers[..handle.worker_count], handle.lanes[..handle.lane_count]);
        if health.stopped {
            return health.result;
        }
        let policy = runtime_resolve_status(options, handle, status_resolved);
        if !policy.ok {
            return policy;
        }
        if health.updated {
            continue;
        }
        if shutdown_signal_requested(options.signal_token) {
            return ServerResult {
                ok: true,
                ..
            };
        }
        let started = runtime_owners_ready(handle.workers[..handle.worker_count])
            && runtime_owners_ready(handle.lanes[..handle.lane_count]);
        for index in listeners.len {
            interests[index] = if started {
                silly_transport::READ
            } else {
                0
            };
        }
        let timeout = if options.signal_token > 0 {
            min(100, options.worker.poll_timeout_ms)
        } else {
            options.worker.poll_timeout_ms
        };
        let ready = silly_transport::poll(fds, interests, events, timeout);
        if ready.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        if ready.status != silly_transport::IoStatus.Ready {
            return runtime_io_failure(ServerError.Poll, ready);
        }
        if events[4] != 0 {
            return ServerResult {
                ok: true,
                ..
            };
        }
        let admitted = runtime_accept_ready(options, listeners, handle.workers[..handle.worker_count], cursor, events);
        if !admitted.ok {
            return admitted;
        }
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn runtime_accept(options: RuntimeOptions, listener: silly_transport::Descriptor,
    workers: RuntimeWorker[:], next_owner: i64&, listener_id: i64 = 0) -> ServerResult {
    for attempt in 1 {
        var accepted = silly_transport::accept(listener);
        if accepted.status == silly_transport::IoStatus.WouldBlock
            || accepted.status == silly_transport::IoStatus.Interrupted {
            break;
        }
        if accepted.status != silly_transport::IoStatus.Ready {
            return ServerResult {
                ok: false,
                error: ServerError.Accept,
                system_error: accepted.error,
                ..
            };
        }
        let clock = silly_transport::monotonic_ms();
        if clock.status != silly_transport::IoStatus.Ready {
            silly_transport::close(accepted.descriptor);
            return worker_io_failure(ServerError.Clock, clock);
        }
        for candidate in workers.len {
            let owner = next_owner;
            next_owner = (next_owner + 1) % workers.len;
            let transferred = route_accept(owner, workers[owner].writer, accepted.descriptor, listener_id, clock.count);
            if transferred == PublishResult.Full {
                continue;
            }

            if transferred == PublishResult.QueuedOwnerGone {
                return ServerResult {
                    ok: false,
                    error: ServerError.Wake,
                    message: "io owner disappeared",
                    ..
                };
            }
            break;
        }

        silly_transport::close(accepted.descriptor);
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn runtime_io_failure(error: ServerError, result: silly_transport::IoResult) -> ServerResult {
    return ServerResult {
        ok: false,
        error: error,
        system_error: result.error,
        ..
    };
}

fn runtime_owners_ready(owners: RuntimeWorker[:]) -> bool {
    for owner in owners {
        if !owner.ready {
            return false;
        }
    }
    return true;
}

struct RuntimeHealth {
    updated: bool = false,
    stopped: bool = false,
    result: ServerResult = ServerResult {
        ok: true,
        ..
    },
}

fn runtime_report_health(workers: RuntimeWorker[:], lanes: RuntimeWorker[:]) -> RuntimeHealth {
    let report, present = qpoll<WorkerReport>();
    if present {
        if report.owner < 0 || report.owner >= workers.len {
            return invalid_runtime_report();
        }
        if report.status_prepared {
            let worker .= workers[report.owner];
            worker.status_prepared = true;
            worker.status_modules = report.status_modules;
            worker.status_duration_stats = report.status_duration_stats;
            worker.server_timing_enabled = report.server_timing_enabled;
            return RuntimeHealth {
                updated: true,
                ..
            };
        }
        if !report.ready {
            workers[report.owner].terminal_reported = true;
            return RuntimeHealth {
                stopped: true,
                result: unexpected_owner_result(worker_result(report), workers[report.owner].ready),
                ..
            };
        }
        workers[report.owner].ready = true;
        return RuntimeHealth {
            updated: true,
            ..
        };
    }
    let lane_report, lane_present = qpoll<ExecutorReport>();
    if lane_present {
        if lane_report.lane < 0 || lane_report.lane >= lanes.len {
            return invalid_runtime_report();
        }
        if !lane_report.ready {
            lanes[lane_report.lane].terminal_reported = true;
            return RuntimeHealth {
                stopped: true,
                result: unexpected_owner_result(executor_result(lane_report), lanes[lane_report.lane].ready),
                ..
            };
        }
        lanes[lane_report.lane].ready = true;
        return RuntimeHealth {
            updated: true,
            ..
        };
    }
    return RuntimeHealth {
    };
}

fn runtime_check_reports(workers: RuntimeWorker[:], lanes: RuntimeWorker[:]) -> RuntimeHealth {
    let health = runtime_report_health(workers, lanes);
    if health.updated || health.stopped {
        return health;
    }
    let event, exited = qpoll<RuntimeExit>();
    if !exited || !record_runtime_exit(event, workers, lanes) {
        return RuntimeHealth {
        };
    }

    for attempt in 16 {
        let final = runtime_report_health(workers, lanes);
        if final.stopped {
            return final;
        }
        if !final.updated {
            break;
        }
    }
    if event.lane {
        lanes[event.index].aborted = !event.ok || !lanes[event.index].terminal_reported;
    } else {
        workers[event.index].aborted = !event.ok || !workers[event.index].terminal_reported;
    }
    return RuntimeHealth {
        stopped: true,
        result: ServerResult {
            ok: false,
            error: ServerError.WorkerAborted,
            stage: if event.lane {
                if lanes[event.index].ready {
                    ServerStage.Service
                } else {
                    ServerStage.Startup
                }
            } else if workers[event.index].ready {
                ServerStage.Service
            } else {
                ServerStage.Startup
            },
            ..
        },
        ..
    };
}

fn invalid_runtime_report() -> RuntimeHealth {
    return RuntimeHealth {
        stopped: true,
        result: ServerResult {
            ok: false,
            error: ServerError.InvalidOptions,
            ..
        },
        ..
    };
}

fn unexpected_owner_result(result: ServerResult, ready: bool) -> ServerResult {
    if !result.ok {
        return result;
    }
    return ServerResult {
        ok: false,
        error: ServerError.WorkerExited,
        stage: if ready {
            ServerStage.Service
        } else {
            ServerStage.Startup
        },
        message: "owner stopped before shutdown",
        ..
    };
}

struct RuntimeAcceptCursor {
    owner: i64 = 0,
    listener: i64 = 0,
}

fn runtime_accept_ready(options: RuntimeOptions, listeners: silly_transport::Descriptor[:],
    workers: RuntimeWorker[:], cursor: RuntimeAcceptCursor&, events: i32[:]) -> ServerResult {
    for index in listeners.len {
        if (events[index] & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
            return ServerResult {
                ok: false,
                error: ServerError.Listen,
                ..
            };
        }
    }
    for attempt in options.worker.accepts_per_turn {
        let index = cursor.listener;
        cursor.listener = (cursor.listener + 1) % listeners.len;
        if (events[index] & silly_transport::READ) != 0 {
            let admitted = runtime_accept(options, listeners[index], workers, cursor.owner, index);
            if !admitted.ok {
                return admitted;
            }
        }
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn runtime_resolve_status(options: RuntimeOptions, handle: ShutdownHandle&, resolved: bool&) -> ServerResult {
    if resolved || !runtime_status_prepared(handle.workers[..handle.worker_count]) {
        return ServerResult {
            ok: true,
            ..
        };
    }
    resolved = true;
    return runtime_status_distribute(options, handle);
}

fn runtime_status_prepared(workers: RuntimeWorker[:]) -> bool {
    for worker in workers {
        if !worker.status_prepared && !worker.ready {
            return false;
        }
    }
    return true;
}

fn runtime_status_distribute(options: RuntimeOptions, handle: ShutdownHandle&) -> ServerResult {
    var modules = 0;
    var duration_stats = false;
    var timing_enabled = false;
    for worker in handle.workers[..handle.worker_count] {
        modules |= worker.status_modules;
        duration_stats = duration_stats || worker.status_duration_stats;
        timing_enabled = timing_enabled || worker.server_timing_enabled;
    }
    var worker = options.worker;
    worker.listener_protocols = options.listener_protocols;
    for index in 4 {
        worker.listener_tls_provider[index] = protocol_tls_provider(
            options.listener_protocols[index], options.listener_tls_provider[index]);
    }
    worker.listener_tls_context = options.listener_tls_context;
    worker.listener_proxy_protocol = options.listener_proxy_protocol;
    let settings = worker_server_options(worker);
    settings.status_modules = modules;
    settings.status_duration_stats = duration_stats;
    settings.server_timing_enabled = timing_enabled;
    settings.status_expected = handle.worker_count;
    let capacity = server_required_buffer_bytes(settings);
    let executor_bytes = runtime_executor_payload_bytes(options);
    if !capacity.ok || capacity.bytes > settings.buffer_bytes_max
        || executor_bytes >= options.buffer_bytes_max
        || capacity.bytes > (options.buffer_bytes_max - executor_bytes) / handle.worker_count {
        return ServerResult {
            ok: false,
            stage: ServerStage.Startup,
            error: ServerError.InvalidOptions,
            message: "runtime status storage budget exceeded",
            ..
        };
    }
    if modules != 0 || duration_stats {
        initialize_status_mailboxes(handle.worker_count);
        handle.status_mailboxes = true;
    }
    let now = if modules != 0 || duration_stats {
        status_clock()
    } else {
        -1
    };
    if handle.workers[0].status_prepared {
        status_policy_send<IoOwner0>(handle.epoch, modules, duration_stats, now);
    }
    if handle.worker_count > 1 && handle.workers[1].status_prepared {
        status_policy_send<IoOwner1>(handle.epoch, modules, duration_stats, now);
    }
    if handle.worker_count > 2 && handle.workers[2].status_prepared {
        status_policy_send<IoOwner2>(handle.epoch, modules, duration_stats, now);
    }
    if handle.worker_count > 3 && handle.workers[3].status_prepared {
        status_policy_send<IoOwner3>(handle.epoch, modules, duration_stats, now);
    }
    return ServerResult {
        ok: true,
        ..
    };
}
