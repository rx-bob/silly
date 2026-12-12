namespace silly;

import quill from "../../../vendors/quill";

import src.http.response.response_identity_options;
import src.runtime.execution.executor_types;
import src.tunnel.tunnel_types;

let IO_WORKERS_MAX = 4;

struct WorkerOptions {
    response_identity: ResponseIdentityOptions = ResponseIdentityOptions {
    },
    log_config: quill::Config = DEFAULT_SERVER_LOG,
    log_selection: ServerLog = ServerLog.Configured,
    resolved_logger: quill::Logger = DISABLED_LOGGER,
    log_resolved: bool = false,
    error_log: ErrorLog = ErrorLog.Inherit,
    resolved_error_logger: quill::Logger = DISABLED_LOGGER,
    access_log_registry: i64 = 0,
    owned_access_log_registry: bool = false,
    error_log_sink: i64 = 0,
    error_log_system_error: i32 = 0,
    send_informational: SendInformational = SendInformational.ExceptH1,
    http2_test_observations: bool = false,
    listener_protocols: ListenerProtocols[4] = [ListenerProtocols.Http1; 4],
    listener_tls_provider: i64[4] = [0; 4],
    listener_tls_context: i64[4] = [0; 4],
    listener_proxy_protocol: bool[4] = [false; 4],
    limits: Limits = Limits {
    },
    connections_max: i64 = 16,
    response_head_bytes_max: i64 = 64 * 1024,
    buffer_bytes_max: i64 = 512 * 1024 * 1024,
    work_bytes_per_turn: i64 = 64 * 1024,
    accepts_per_turn: i64 = 16,
    dispatches_per_turn: i64 = 16,
    idle_timeout_ms: i64 = 30000,
    handshake_timeout_ms: i64 = 10000,
    handshakes_max: i64 = 1,
    head_timeout_ms: i64 = 30000,
    body_timeout_ms: i64 = 30000,
    write_timeout_ms: i64 = 30000,
    poll_timeout_ms: i32 = 100,
    body_limits: BodyLimits = BodyLimits {
    },
    body_read_bytes_max: i64 = 16384,
    route_limits: RouteLimits = RouteLimits {
    },
    tunnel: TunnelOptions = TunnelOptions {
    },
}

struct RuntimeOptions {
    listener_protocols: ListenerProtocols[4] = [ListenerProtocols.Http1; 4],
    listener_tls_provider: i64[4] = [0; 4],
    listener_tls_context: i64[4] = [0; 4],
    listener_proxy_protocol: bool[4] = [false; 4],
    shutdown_timeout_ms: i64 = 5000,
    signal_token: i64 = 0,
    workers: i64 = 1,
    accept_queue_max: i64 = 16,
    connections_max: i64 = 64,
    buffer_bytes_max: i64 = 512 * 1024 * 1024,
    worker: WorkerOptions = WorkerOptions {
    },
    executor: ExecutorOptions = ExecutorOptions {
    },
}

fn worker_server_options(options: WorkerOptions) -> ServerOptions {
    var server = ServerOptions {
        response_identity: options.response_identity,
        log_config: options.log_config,
        log_selection: options.log_selection,
        resolved_logger: options.resolved_logger,
        error_log: options.error_log,
        resolved_error_logger: options.resolved_error_logger,
        access_log_registry: options.access_log_registry,
        owned_access_log_registry: options.owned_access_log_registry,
        error_log_sink: options.error_log_sink,
        error_log_system_error: options.error_log_system_error,
        log_resolved: options.log_resolved,
        send_informational: options.send_informational,
        http2_test_observations: options.http2_test_observations,
        listener_protocols: options.listener_protocols,
        listener_tls_provider: options.listener_tls_provider,
        listener_tls_context: options.listener_tls_context,
        listener_proxy_protocol: options.listener_proxy_protocol,
        limits: options.limits,
        connections_max: options.connections_max,
        response_head_bytes_max: options.response_head_bytes_max,
        buffer_bytes_max: options.buffer_bytes_max,
        work_bytes_per_turn: options.work_bytes_per_turn,
        accepts_per_turn: options.accepts_per_turn,
        dispatches_per_turn: options.dispatches_per_turn,
        idle_timeout_ms: options.idle_timeout_ms,
        handshake_timeout_ms: options.handshake_timeout_ms,
        handshakes_max: options.handshakes_max,
        head_timeout_ms: options.head_timeout_ms,
        body_timeout_ms: options.body_timeout_ms,
        write_timeout_ms: options.write_timeout_ms,
        poll_timeout_ms: options.poll_timeout_ms,
        body_limits: options.body_limits,
        body_read_bytes_max: options.body_read_bytes_max,
        route_limits: options.route_limits,
        tunnel: options.tunnel,
        ..
    };
    for index in 4 {
        if options.listener_tls_provider[index] != 0 {
            server.tls_provider = options.listener_tls_provider[index];
            server.tls_context = options.listener_tls_context[index];
            break;
        }
    }
    return server;
}

fn worker_options(options: ServerOptions) -> WorkerOptions {
    return WorkerOptions {
        response_identity: options.response_identity,
        log_config: options.log_config,
        log_selection: options.log_selection,
        resolved_logger: options.resolved_logger,
        error_log: options.error_log,
        resolved_error_logger: options.resolved_error_logger,
        access_log_registry: options.access_log_registry,
        owned_access_log_registry: options.owned_access_log_registry,
        error_log_sink: options.error_log_sink,
        error_log_system_error: options.error_log_system_error,
        log_resolved: options.log_resolved,
        send_informational: options.send_informational,
        http2_test_observations: options.http2_test_observations,
        listener_protocols: options.listener_protocols,
        listener_tls_provider: options.listener_tls_provider,
        listener_tls_context: options.listener_tls_context,
        listener_proxy_protocol: options.listener_proxy_protocol,
        limits: options.limits,
        connections_max: options.connections_max,
        response_head_bytes_max: options.response_head_bytes_max,
        buffer_bytes_max: options.buffer_bytes_max,
        work_bytes_per_turn: options.work_bytes_per_turn,
        accepts_per_turn: options.accepts_per_turn,
        dispatches_per_turn: options.dispatches_per_turn,
        idle_timeout_ms: options.idle_timeout_ms,
        handshake_timeout_ms: options.handshake_timeout_ms,
        handshakes_max: options.handshakes_max,
        head_timeout_ms: options.head_timeout_ms,
        body_timeout_ms: options.body_timeout_ms,
        write_timeout_ms: options.write_timeout_ms,
        poll_timeout_ms: options.poll_timeout_ms,
        body_limits: options.body_limits,
        body_read_bytes_max: options.body_read_bytes_max,
        route_limits: options.route_limits,
        tunnel: options.tunnel,
    };
}

fn worker_buffer_bytes(options: WorkerOptions) -> i64 {
    let server = worker_server_options(options);
    let size = server_required_buffer_bytes(server);
    return if size.ok {
        size.bytes
    } else {
        -1
    };
}

fn runtime_connections_reserved(options: RuntimeOptions) -> i64 {
    return options.workers * (options.worker.connections_max + options.accept_queue_max + 1) + 1;
}

fn valid_runtime_options(options: RuntimeOptions) -> bool {
    if options.shutdown_timeout_ms < 0 || options.signal_token < 0 || options.workers <= 0
        || options.workers > IO_WORKERS_MAX || options.accept_queue_max <= 0
        || options.connections_max <= 1 || options.buffer_bytes_max <= 0 {
        return false;
    }
    if !valid_server_options(worker_server_options(options.worker)) || !valid_executor_options(options.executor) {
        return false;
    }
    let per_worker = (options.connections_max - 1) / options.workers;
    if options.worker.connections_max >= per_worker - 1
        || options.accept_queue_max > per_worker - options.worker.connections_max - 1 {
        return false;
    }
    let executor_bytes = runtime_executor_payload_bytes(options);
    if executor_bytes >= options.buffer_bytes_max {
        return false;
    }
    return worker_buffer_bytes(options.worker) <= (options.buffer_bytes_max - executor_bytes) / options.workers;
}

const EXECUTOR_PAYLOAD_SLOT_BYTES = 86016;

fn runtime_executor_payload_bytes(options: RuntimeOptions) -> i64 {
    if options.executor.lanes == 0 {
        return 0;
    }
    return (options.executor.lanes * (options.executor.queue_max + 6)
        + options.workers * (options.executor.outstanding_per_owner * (INFORMATIONAL_BLOCKS_MAX + 1)
        + 3)) * EXECUTOR_PAYLOAD_SLOT_BYTES;
}
