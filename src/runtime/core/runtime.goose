namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.runtime.core.runtime_control;
import src.runtime.core.runtime_executor;
import src.runtime.core.runtime_listeners;
import src.runtime.core.runtime_mailbox;
import src.runtime.core.runtime_monitor;
import src.runtime.core.runtime_supervisor;
import src.runtime.execution.executor;
import src.runtime.shutdown.shutdown;
import src.runtime.shutdown.shutdown_types;
import src.runtime.worker.worker_message;
import src.runtime.worker.worker_options;
import src.server.connection.server_errors;

fn run_runtime<C, W>(options: RuntimeOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, seed: C) -> ServerResult {
    var listeners: silly_transport::Descriptor[1] = [listener];
    return run_runtime_listeners(options, listeners, wake, seed, W);
}

fn run_runtime_listeners<C, W>(options: RuntimeOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, seed: C) -> ServerResult {
    fn no_lanes(settings: RuntimeOptions, workers: RuntimeWorker[:], lanes: RuntimeWorker[:],
        report_wake: i32, config: C, epoch: i64) {
    }
    return run_runtime_entry(options, listeners, wake, seed, false, W, no_lanes);
}

fn run_runtime_entry<C, W, S>(options: RuntimeOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, seed: C, executor: bool) -> ServerResult {
    var resolved = options;
    var log_options = worker_server_options(resolved.worker);
    let outer = !log_options.log_resolved;
    let owned_log = resolve_server_log(log_options);
    let registry_ready = ensure_access_log_registry(log_options);
    resolved.worker.resolved_logger = log_options.resolved_logger;
    resolved.worker.resolved_error_logger = log_options.resolved_error_logger;
    resolved.worker.access_log_registry = log_options.access_log_registry;
    resolved.worker.owned_access_log_registry = log_options.owned_access_log_registry;
    resolved.worker.error_log_sink = log_options.error_log_sink;
    resolved.worker.error_log_system_error = log_options.error_log_system_error;
    resolved.worker.log_resolved = true;
    var control = wake;
    var result = ServerResult {
        ok: false,
        error: ServerError.InvalidOptions,
        stage: ServerStage.Startup,
        message: "invalid runtime options",
        ..
    };
    var validation = resolved;
    validation.worker.listener_protocols = options.listener_protocols;
    for index in 4 {
        validation.worker.listener_tls_provider[index] = protocol_tls_provider(
            options.listener_protocols[index], options.listener_tls_provider[index]);
    }
    validation.worker.listener_tls_context = options.listener_tls_context;
    validation.worker.listener_proxy_protocol = options.listener_proxy_protocol;
    if registry_ready && log_options.error_log_system_error == 0
        && valid_runtime_options(validation) && (executor || options.executor.lanes == 0)
        && valid_runtime_listeners(listeners, wake) && valid_runtime_tls(options, listeners.len) {
        if acquire_runtime_lease() {
            result = runtime_owned(resolved, listeners, control, seed, W, S);
            if result.drain == DrainStatus.None {
                release_runtime_lease();
            }
        } else {
            result.error = if runtime_control_poisoned() {
                ServerError.WorkerAborted
            } else {
                ServerError.ShutdownBusy
            };
            result.message = "runtime ownership is retained or poisoned";
        }
    } else if log_options.error_log_system_error != 0 || !registry_ready {
        result.error = ServerError.AccessLogSink;
        result.system_error = if log_options.error_log_system_error != 0 {
            log_options.error_log_system_error
        } else {
            12
        };
        result.message = "cannot initialize access/error log sink";
    }
    close_runtime_inputs(listeners, control);
    finish_runtime_entry(result, log_options, outer, owned_log);
    return result;
}

fn finish_runtime_entry(result: ServerResult&, logs: ServerOptions&, outer: bool, owned_log: bool) {
    if result.drain == DrainStatus.Incomplete {
        result.pending.logger = logs.resolved_logger;
        result.pending.error_logger = logs.resolved_error_logger;
        result.pending.owned_log = owned_log;
        result.pending.report_log = outer;
        result.pending.access_log_registry = logs.access_log_registry;
        result.pending.owned_access_log_registry = logs.owned_access_log_registry;
        result.pending.error_log_sink = logs.error_log_sink;
    } else {
        if outer {
            report_server_failure(logs.resolved_error_logger,
                logs.access_log_registry, logs.error_log_sink, result);
        }
        if owned_log {
            quill::close(logs.resolved_logger);
        }
        if logs.owned_access_log_registry {
            silly_transport::access_log_registry_close(logs.access_log_registry);
        }
    }
}

fn runtime_owned<C, W, S>(options: RuntimeOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, seed: C) -> ServerResult {
    initialize_runtime_mailboxes(options.accept_queue_max);
    initialize_executor_mailboxes(options.executor, options.workers);
    qlimit<RuntimeExit>(8);
    var handle = ShutdownHandle {
        access_log_registry: options.worker.access_log_registry,
        owned_access_log_registry: false,
        error_log_sink: options.worker.error_log_sink,
        worker_count: options.workers,
        lane_count: options.executor.lanes,
        accept_capacity: options.accept_queue_max,
        task_capacity: options.executor.queue_max,
        reply_capacity: options.executor.outstanding_per_owner,
        ..
    };
    for index in listeners.len {
        let provider = protocol_tls_provider(
            options.listener_protocols[index], options.listener_tls_provider[index]);
        if provider != 0 {
            if silly_transport::silly_native_tls_context_retain(provider,
                options.listener_tls_context[index]) == 0 {
                release_runtime_tls(handle);
                var result = invalid_shutdown_result(ServerError.InvalidOptions);
                result.stage = ServerStage.Startup;
                return result;
            }
            handle.tls_provider[index] = provider;
            handle.tls_context[index] = options.listener_tls_context[index];
        }
    }
    let opened = open_shutdown_owners(handle);
    if !opened.ok {
        release_runtime_tls(handle);
        return opened;
    }
    handle.epoch = runtime_control_begin();
    if handle.epoch <= 0 {
        close_runtime_owners(handle.workers);
        close_runtime_owners(handle.lanes);
        silly_transport::close(handle.reports_reader);
        silly_transport::close(handle.reports_writer);
        release_runtime_tls(handle);
        var result = invalid_shutdown_result(ServerError.ShutdownBusy);
        result.stage = ServerStage.Startup;
        return result;
    }
    handle.active = true;
    let epoch = handle.epoch;
    let report_wake = handle.reports_writer.fd;
    S(options, handle.workers[..options.workers], handle.lanes[..options.executor.lanes], report_wake, seed, epoch);
    spawn_runtime_workers(options, handle, seed, listeners.len, W);
    let result = runtime_supervise(options, listeners, wake, handle);
    remember_shutdown_result(handle, result);
    runtime_control_close(epoch);
    close_runtime_listeners(listeners);
    begin_runtime_drain(handle);
    if !result.ok {
        runtime_control_cancel(epoch);
        notify_shutdown_owners(handle);
    }
    return resume_shutdown(handle, options.shutdown_timeout_ms);
}

fn open_shutdown_owners(handle: ShutdownHandle&) -> ServerResult {
    var reports = silly_transport::wake_pair();
    if reports.status != silly_transport::IoStatus.Ready {
        return ServerResult {
            ok: false,
            error: ServerError.Wake,
            stage: ServerStage.Startup,
            system_error: reports.error,
            ..
        };
    }
    let opened = open_runtime_owners(handle.workers[..handle.worker_count], handle.lanes[..handle.lane_count]);
    if !opened.ok {
        silly_transport::close(reports.reader);
        silly_transport::close(reports.writer);
        return opened;
    }
    handle.reports_reader = reports.reader;
    handle.reports_writer = reports.writer;
    return opened;
}

fn spawn_runtime_workers<C, W>(options: RuntimeOptions, handle: ShutdownHandle&,
    seed: C, listener_count: i64) {
    let workers = handle.workers[..options.workers];
    let lanes = handle.lanes[..options.executor.lanes];
    let writers = runtime_owner_writers(lanes);
    var worker_settings = options.worker;
    worker_settings.listener_protocols = options.listener_protocols;
    for index in 4 {
        worker_settings.listener_tls_provider[index] = protocol_tls_provider(
            options.listener_protocols[index], options.listener_tls_provider[index]);
    }
    worker_settings.listener_tls_context = options.listener_tls_context;
    worker_settings.listener_proxy_protocol = options.listener_proxy_protocol;
    for owner in workers.len {
        workers[owner].thread = thread_spawn_contained(W, WorkerStart {
                control_epoch: handle.epoch,
                options: worker_settings,
                owner: owner,
                wake: workers[owner].reader.fd,
                report_wake: handle.reports_writer.fd,
                executor: options.executor,
                lane_writers: writers,
                listener_count: listener_count,
                owner_count: workers.len,
            }, seed);
        workers[owner].reader.fd = -1;
        start_runtime_monitor(workers[owner], false, owner, handle.reports_writer.fd);
    }
}

fn open_runtime_workers(workers: RuntimeWorker[:]) -> ServerResult {
    for owner in workers.len {
        let pair = silly_transport::wake_pair();
        if pair.status != silly_transport::IoStatus.Ready {
            for &worker in workers {
                silly_transport::close(worker.reader);
                silly_transport::close(worker.writer);
            }
            return ServerResult {
                ok: false,
                error: ServerError.Wake,
                stage: ServerStage.Startup,
                message: "worker wake creation failed",
                system_error: pair.error,
                ..
            };
        }
        workers[owner].reader = pair.reader;
        workers[owner].writer = pair.writer;
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn serve_runtime<C, W>(address: const u8[:], port: i32, options: RuntimeOptions, seed: C) -> ServerResult {
    var resolved = options;
    var log_options = worker_server_options(resolved.worker);
    let outer = !log_options.log_resolved;
    let owned = resolve_server_log(log_options);
    let registry_ready = ensure_access_log_registry(log_options);
    resolved.worker.resolved_logger = log_options.resolved_logger;
    resolved.worker.resolved_error_logger = log_options.resolved_error_logger;
    resolved.worker.access_log_registry = log_options.access_log_registry;
    resolved.worker.owned_access_log_registry = false;
    resolved.worker.error_log_sink = log_options.error_log_sink;
    resolved.worker.error_log_system_error = log_options.error_log_system_error;
    resolved.worker.log_resolved = true;
    var result = if registry_ready && log_options.error_log_system_error == 0 {
        serve_runtime_resolved(address, port, resolved, seed, W)
    } else {
        ServerResult {
            ok: false,
            error: ServerError.AccessLogSink,
            stage: ServerStage.Startup,
            message: "cannot initialize access/error log sink",
            system_error: if log_options.error_log_system_error != 0 {
                log_options.error_log_system_error
            } else {
                12
            },
            ..
        }
    };
    if result.drain == DrainStatus.Incomplete {
        result.pending.logger = log_options.resolved_logger;
        result.pending.error_logger = log_options.resolved_error_logger;
        result.pending.owned_log = owned;
        result.pending.report_log = outer;
        result.pending.access_log_registry = log_options.access_log_registry;
        result.pending.owned_access_log_registry = log_options.owned_access_log_registry;
        result.pending.error_log_sink = log_options.error_log_sink;
    } else {
        if outer {
            report_server_failure(log_options.resolved_error_logger, log_options.access_log_registry,
                log_options.error_log_sink, result);
        }
        if owned {
            quill::close(log_options.resolved_logger);
        }
        if log_options.owned_access_log_registry {
            silly_transport::access_log_registry_close(log_options.access_log_registry);
        }
    }
    return result;
}

fn serve_runtime_resolved<C, W>(address: const u8[:], port: i32, options: RuntimeOptions, seed: C) -> ServerResult {
    if !valid_runtime_options(options) || port < 0 || port > 65535 {
        return ServerResult {
            ok: false,
            error: ServerError.InvalidOptions,
            stage: ServerStage.Startup,
            ..
        };
    }
    var listener = silly_transport::listen(address, port, 128);
    if listener.status != silly_transport::IoStatus.Ready {
        return ServerResult {
            ok: false,
            error: ServerError.Listen,
            stage: ServerStage.Startup,
            system_error: listener.error,
            ..
        };
    }
    var wake = silly_transport::wake_pair();
    if wake.status != silly_transport::IoStatus.Ready {
        silly_transport::close(listener.descriptor);
        return ServerResult {
            ok: false,
            error: ServerError.Wake,
            stage: ServerStage.Startup,
            system_error: wake.error,
            ..
        };
    }
    let result = run_runtime(options, listener.descriptor, wake.reader, seed, W);
    silly_transport::close(wake.writer);
    return result;
}

fn valid_runtime_tls(options: RuntimeOptions, count: i64) -> bool {
    for index in 4 {
        let provider = protocol_tls_provider(
            options.listener_protocols[index], options.listener_tls_provider[index]);
        let context = options.listener_tls_context[index];
        if (h2_listener(options.listener_protocols[index]) && options.listener_tls_provider[index] != 0)
            || (provider == 0) != (context == 0)
            || (index >= count && (provider != 0 || h2_listener(options.listener_protocols[index]))) {
            return false;
        }
        if provider != 0 && silly_transport::silly_native_tls_inventory_fits(provider,
            options.workers * options.worker.connections_max) == 0 {
            return false;
        }
    }
    return true;
}

fn release_runtime_tls(handle: ShutdownHandle&) {
    for index in 4 {
        if handle.tls_context[index] != 0 {
            silly_transport::silly_native_tls_context_release(handle.tls_provider[index], handle.tls_context[index]);
            handle.tls_context[index] = 0;
            handle.tls_provider[index] = 0;
        }
    }
}
