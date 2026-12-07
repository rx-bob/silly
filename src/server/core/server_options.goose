namespace silly;

import quill from "../../../vendors/quill";

import src.http2.session.streams;
import src.server.connection.server_errors;

const DEFAULT_SERVER_LOG = quill::Config {
    output: quill::Output.Stderr,
    async: true,
    ..
};
const DISABLED_LOGGER = quill::Logger {
    cfg: quill::Config {
        level: quill::OFF,
        ..
    },
    use_color: false,
    fd: -1,
    ctx: "",
    ..
};

struct DiagnosticDestination {
    logger: quill::Logger = DISABLED_LOGGER,
    registry: i64 = 0,
    sink: i64 = 0,
}

fn error_destination(options: ServerOptions) -> DiagnosticDestination {
    return DiagnosticDestination {
        logger: options.resolved_error_logger,
        registry: options.access_log_registry,
        sink: options.error_log_sink,
    };
}

enum ServerLog {
    Configured,
    Borrowed {
        logger: quill::Logger,
    },
}

enum ErrorLog {
    Inherit,
    Borrowed {
        logger: quill::Logger,
    },
    Pipe {
        command: u8[..256] = [],
    },
}

fn error_log_pipe(command: const u8[:]) -> ErrorLog {
    if command.len <= 0 || command.len > 256 {
        return ErrorLog.Pipe {
        };
    }
    var stored: u8[..256] = [];
    stored.append(command);
    return ErrorLog.Pipe {
        command: stored
    };
}

fn error_log_pipe_command_valid(command: const u8[:]) -> bool {
    if command.len <= 0 || command.len > 256 {
        return false;
    }
    for index in command.len {
        if command[index] == 0 {
            return false;
        }
    }
    return true;
}

fn resolve_error_log(options: ServerOptions&) {
    match options.error_log {
        Inherit => {
            options.resolved_error_logger = options.resolved_logger;
        },
        Borrowed borrowed => {
            options.resolved_error_logger = borrowed.logger;
        },
        Pipe pipe => {
            options.resolved_error_logger = options.resolved_logger;
            if options.error_log_sink != 0 || !ensure_access_log_registry(options) {
                return;
            }
            if !error_log_pipe_command_valid(pipe.command) {
                options.error_log_system_error = 22;
                return;
            }
            var target: u8[>..] = [];
            target.push('|');
            target.append(pipe.command);
            options.error_log_sink = silly_transport::access_log_sink_open(options.access_log_registry, target);
            if options.error_log_sink == 0 {
                options.error_log_system_error = silly_transport::access_log_registry_error(
                    options.access_log_registry);
            }
        },
    }
}

fn ensure_access_log_registry(options: ServerOptions&) -> bool {
    if options.access_log_registry != 0 {
        return true;
    }
    options.access_log_registry = silly_transport::access_log_registry_create();
    if options.access_log_registry == 0 {
        options.error_log_system_error = 12;
        return false;
    }
    options.owned_access_log_registry = true;
    return true;
}

fn resolve_server_log(options: ServerOptions&) -> bool {
    return resolve_server_log_with(options, open_server_log_sink);
}

fn open_server_log_sink(logger: quill::Logger&, config: quill::Config) -> i64 {
    if quill::quill_jit() != 0 {
        return 0;
    }
    match config.output {
        RotatingFile file => {
            if logger.fd >= 0 {
                let daily: i32 = if file.daily {
                    1
                } else {
                    0
                };
                let open_options = quill::SinkOpenOptions {
                    max_bytes: file.max_bytes,
                    keep: file.keep,
                    daily: daily,
                    synchronous: 0,
                    queue: logger.cfg.queue,
                };
                let sink = quill::quill_sink_open_rotating(logger.fd, file.path, open_options);
                if sink != 0 {
                    logger.fd = -1;
                    logger.cfg.output = config.output;
                }
                return sink;
            }
            return quill::quill_sink_open(2, logger.cfg.queue);
        },
        _ => {
            let dest = if logger.fd >= 0 {
                logger.fd
            } else if logger.cfg.output == quill::Output.Stderr {
                2
            } else {
                1
            };
            return quill::quill_sink_open(dest, logger.cfg.queue);
        },
    }
}

fn resolve_server_log_with<Open>(options: ServerOptions&) -> bool {
    if options.log_resolved {
        resolve_error_log(options);
        return false;
    }
    options.log_resolved = true;
    match options.log_selection {
        Borrowed borrowed => {
            options.resolved_logger = borrowed.logger;
            resolve_error_log(options);
            return false;
        },
        Configured => {
        },
    }
    var cfg = options.log_config;
    if cfg.level >= quill::OFF {
        options.resolved_logger = quill::Logger {
            cfg: cfg,
            use_color: false,
            fd: -1,
            ctx: "",
            ..
        };
        resolve_error_log(options);
        return false;
    }
    let async_requested = cfg.async;
    var rotating = false;
    match cfg.output {
        RotatingFile file => {
            rotating = true;
            cfg.output = quill::Output.File {
                path: file.path,
            };
        },
        _ => {
        },
    }
    cfg.async = false;
    var logger = quill::new(cfg);
    let async_needed = async_requested || rotating;
    if async_needed {
        let sink = Open(logger, options.log_config);
        if sink == 0 {
            quill::close(logger);
            logger.cfg.level = quill::OFF;
            quill::quill_write(2, "silly: cannot start async logger; access logging disabled\n");
        } else {
            logger.sink = sink;
            logger.cfg.async = true;
        }
    }
    options.resolved_logger = logger;
    resolve_error_log(options);
    return true;
}

let TLS_SESSION_BYTES = 1024 * 1024;

struct Http2Limits {
    max_streams: i64 = 2,
    max_running_requests: i64 = 2,
    max_streaming_requests: i64 = 1,
    input_window_bytes: i64 = H2_INITIAL_CREDIT,
    idle_timeout_ms: i64 = 10000,
}

struct BufferSizeResult {
    ok: bool,
    bytes: i64 = 0,
}

enum ListenerProtocols {
    Http1,
    Http1AndHttp2 {
        tls_provider: i64 = 0,
        limits: Http2Limits = Http2Limits {
        },
    },
}

struct ServerOptions {
    log_config: quill::Config = DEFAULT_SERVER_LOG,
    log_selection: ServerLog = ServerLog.Configured,
    resolved_logger: quill::Logger = DISABLED_LOGGER,
    log_resolved: bool = false,
    error_log: ErrorLog = ErrorLog.Inherit,
    resolved_error_logger: quill::Logger = DISABLED_LOGGER,
    access_log_registry: i64 = 0,
    access_sink_ids: i64[256] = [0; 256],
    owned_access_log_registry: bool = false,
    error_log_sink: i64 = 0,
    error_log_system_error: i32 = 0,
    protocols: ListenerProtocols = ListenerProtocols.Http1,
    http2_test_observations: bool = false,
    listener_protocols: ListenerProtocols[4] = [ListenerProtocols.Http1; 4],
    listener_tls_provider: i64[4] = [0; 4],
    listener_tls_context: i64[4] = [0; 4],
    tls_provider: i64 = 0,
    tls_context: i64 = 0,
    address: const u8[:] = "127.0.0.1",
    port: i32 = 8081,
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
}

struct ServerResult {
    ok: bool,
    error: ServerError = ServerError.None,
    stage: ServerStage = ServerStage.Service,
    message: const u8[:] = "",
    system_error: i32 = 0,
    route_issue: RouteIssue = RouteIssue {
    },
    hook_failure: HookResult = HookResult.Ok,
    drain: DrainStatus = DrainStatus.None,
    pending: ShutdownHandle = ShutdownHandle {
    },
    unrecovered_owners: u8 = 0,
}

fn h2_listener(protocols: ListenerProtocols) -> bool {
    return match protocols {
        Http1 => false,
        Http1AndHttp2 => true,
    };
}

fn protocol_http2_limits(protocols: ListenerProtocols) -> Http2Limits {
    return match protocols {
        Http1 => Http2Limits {
        },
        Http1AndHttp2 selected => selected.limits,
    };
}

fn valid_http2_limits(limits: Http2Limits) -> bool {
    return limits.max_streams > 0 && limits.max_streams <= H2_MAX_STREAMS
        && limits.max_running_requests >= 1 && limits.max_running_requests <= 256
        && limits.max_streaming_requests >= 1 && limits.max_streaming_requests <= 256
        && limits.input_window_bytes >= 1 && limits.input_window_bytes <= H2_MAX_CREDIT
        && limits.idle_timeout_ms > 0;
}

fn server_http2_stream_capacity(options: ServerOptions) -> i64 {
    var capacity: i64 = if h2_listener(options.protocols) {
        protocol_http2_limits(options.protocols).max_streams
    } else {
        0
    };
    for protocols in options.listener_protocols {
        if h2_listener(protocols) {
            capacity = max(capacity, protocol_http2_limits(protocols).max_streams);
        }
    }
    return capacity;
}

fn server_http2_input_window_capacity(options: ServerOptions) -> i64 {
    var capacity: i64 = if h2_listener(options.protocols) {
        protocol_http2_limits(options.protocols).input_window_bytes
    } else {
        H2_INITIAL_CREDIT
    };
    for protocols in options.listener_protocols {
        if h2_listener(protocols) {
            capacity = max(capacity, protocol_http2_limits(protocols).input_window_bytes);
        }
    }
    return max(capacity, H2_INITIAL_CREDIT);
}

fn server_http2_request_bytes(options: ServerOptions) -> i64 {
    return max(options.limits.body_bytes_max, server_http2_input_window_capacity(options));
}

fn checked_buffer_add(left: i64, right: i64) -> BufferSizeResult {
    if left < 0 || right < 0 || left > 0x7fffffffffffffff - right {
        return BufferSizeResult {
            ok: false,
        };
    }
    return BufferSizeResult {
        ok: true,
        bytes: left + right,
    };
}

fn checked_buffer_mul(left: i64, right: i64) -> BufferSizeResult {
    if left < 0 || right < 0 || (left > 0 && right > 0x7fffffffffffffff / left) {
        return BufferSizeResult {
            ok: false,
        };
    }
    return BufferSizeResult {
        ok: true,
        bytes: left * right,
    };
}

fn checked_h2_buffer_bytes(options: ServerOptions) -> BufferSizeResult {
    if !server_http2_enabled(options) {
        return BufferSizeResult {
            ok: true,
            ..
        };
    }
    let per_connection = 131072 + H2_MAX_STREAMS * 128;
    let stream_base = checked_buffer_add(262144, server_http2_request_bytes(options));
    if !stream_base.ok {
        return BufferSizeResult {
            ok: false,
        };
    }
    let full_stream = checked_buffer_add(stream_base.bytes,
        max(options.limits.output_bytes_max, CONTINUATION_CHUNK_BYTES));
    if !full_stream.ok {
        return BufferSizeResult {
            ok: false,
        };
    }
    let connection_bytes = checked_buffer_mul(options.connections_max, per_connection);
    let stream_bytes = checked_buffer_mul(server_http2_stream_capacity(options), full_stream.bytes);
    if !connection_bytes.ok || !stream_bytes.ok {
        return BufferSizeResult {
            ok: false,
        };
    }
    return checked_buffer_add(connection_bytes.bytes, stream_bytes.bytes);
}

fn server_required_buffer_bytes(options: ServerOptions) -> BufferSizeResult {
    var per_connection = checked_buffer_add(options.limits.head_bytes_max, options.response_head_bytes_max);
    if !per_connection.ok {
        return per_connection;
    }
    per_connection = checked_buffer_add(per_connection.bytes, options.limits.output_bytes_max);
    if !per_connection.ok {
        return per_connection;
    }
    per_connection = checked_buffer_add(per_connection.bytes, options.limits.body_bytes_max);
    if !per_connection.ok {
        return per_connection;
    }
    per_connection = checked_buffer_add(per_connection.bytes, server_read_bytes(options));
    if !per_connection.ok {
        return per_connection;
    }
    if server_tls_provider(options) != 0 {
        per_connection = checked_buffer_add(per_connection.bytes, TLS_SESSION_BYTES);
        if !per_connection.ok {
            return per_connection;
        }
    }
    let base = checked_buffer_mul(options.connections_max, per_connection.bytes);
    if !base.ok {
        return base;
    }
    let h2 = checked_h2_buffer_bytes(options);
    if !h2.ok {
        return h2;
    }
    return checked_buffer_add(base.bytes, h2.bytes);
}

fn protocol_tls_provider(protocols: ListenerProtocols, legacy: i64) -> i64 {
    return match protocols {
        Http1 => legacy,
        Http1AndHttp2 selected => selected.tls_provider,
    };
}

fn server_http2_enabled(options: ServerOptions) -> bool {
    if h2_listener(options.protocols) {
        return true;
    }
    for protocols in options.listener_protocols {
        if h2_listener(protocols) {
            return true;
        }
    }
    return false;
}

fn h2_buffer_bytes(options: ServerOptions) -> i64 {
    let size = checked_h2_buffer_bytes(options);
    return if size.ok {
        size.bytes
    } else {
        -1
    };
}

fn server_tls_provider(options: ServerOptions) -> i64 {
    return protocol_tls_provider(options.protocols, options.tls_provider);
}

fn valid_server_options(options: ServerOptions) -> bool {
    if (h2_listener(options.protocols) && options.tls_provider != 0)
        || (server_tls_provider(options) == 0) != (options.tls_context == 0) {
        return false;
    }
    if !valid(options.limits) || !valid_body_limits(options.body_limits)
        || options.body_read_bytes_max <= 0 || options.port < 0 || options.port > 65535 {
        return false;
    }
    if h2_listener(options.protocols) && !valid_http2_limits(protocol_http2_limits(options.protocols)) {
        return false;
    }
    for protocols in options.listener_protocols {
        if h2_listener(protocols) && !valid_http2_limits(protocol_http2_limits(protocols)) {
            return false;
        }
    }
    if options.connections_max <= 0 || options.connections_max > silly_transport::POLL_MAX - 2
        || options.response_head_bytes_max < 128 || options.buffer_bytes_max <= 0 {
        return false;
    }
    if options.work_bytes_per_turn <= 0 || options.accepts_per_turn <= 0 || options.dispatches_per_turn <= 0
        || options.accepts_per_turn > options.connections_max || options.idle_timeout_ms <= 0
        || options.handshake_timeout_ms <= 0 || options.handshakes_max <= 0
        || options.handshakes_max > options.connections_max || options.head_timeout_ms <= 0
        || options.body_timeout_ms <= 0 || options.write_timeout_ms <= 0
        || options.poll_timeout_ms <= 0 || options.poll_timeout_ms > options.idle_timeout_ms {
        return false;
    }
    let per_slot = options.buffer_bytes_max / options.connections_max;
    if options.limits.head_bytes_max > per_slot {
        return false;
    }
    let remainder = per_slot - options.limits.head_bytes_max;
    if options.response_head_bytes_max > remainder {
        return false;
    }
    var remaining = remainder - options.response_head_bytes_max;
    if options.limits.output_bytes_max > remaining {
        return false;
    }
    remaining -= options.limits.output_bytes_max;
    if options.limits.body_bytes_max > remaining {
        return false;
    }
    remaining -= options.limits.body_bytes_max;
    if server_tls_provider(options) != 0 {
        remaining -= TLS_SESSION_BYTES;
    }
    if server_read_bytes(options) > remaining {
        return false;
    }
    if server_http2_enabled(options) && server_read_bytes(options) < 24 {
        return false;
    }
    let required = server_required_buffer_bytes(options);
    if !required.ok || required.bytes > options.buffer_bytes_max {
        return false;
    }
    return true;
}

fn server_read_bytes(options: ServerOptions) -> i64 {
    return if options.body_read_bytes_max < options.work_bytes_per_turn {
        options.body_read_bytes_max
    } else {
        options.work_bytes_per_turn
    };
}

fn report_server_failure(logger: const quill::Logger&, result: ServerResult) {
    report_server_failure_to_destination(DiagnosticDestination {
            logger: logger
        }, result);
}

fn report_server_failure(logger: const quill::Logger&, registry: i64, sink: i64, result: ServerResult) {
    report_server_failure_to_destination(DiagnosticDestination {
            logger: logger,
            registry: registry,
            sink: sink,
        }, result);
}

fn deliver_server_diagnostic(destination: DiagnosticDestination, level: quill::Level,
    message: const u8[:], fields: const u8[:]) {
    let logger = destination.logger;
    if !quill::enabled(logger, level) {
        return;
    }
    if destination.sink == 0 {
        quill::deliver(logger, level, message, fields);
        return;
    }
    var line: u8[>..] = [];
    let record = quill::LogRecord {
        cfg: logger.cfg,
        lvl: level,
        time: logger.cfg.time,
        msg: message,
        ctx: logger.ctx,
        fields: fields,
    };
    quill::compose_from_parts(line, record);
    silly_transport::access_log_sink_enqueue(destination.registry, destination.sink, line);
}

fn report_server_failure_to_destination(destination: DiagnosticDestination, result: ServerResult) {
    let logger = destination.logger;
    if result.ok || result.error == ServerError.None || result.error == ServerError.IncompleteDrain
        || !quill::enabled(logger, quill::ERROR) {
        return;
    }
    let cause = match result.error {
        InvalidOptions => "invalid_options",
        Listen => "listen",
        Accept => "accept",
        Wake => "wake",
        Clock => "clock",
        Poll => "poll",
        Routes => "routes",
        Hook => "hook",
        WorkerAborted => "worker_aborted",
        WorkerExited => "worker_exited",
        InvalidShutdownHandle => "invalid_shutdown_handle",
        ShutdownBusy => "shutdown_busy",
        AccessLogSink => "access_log_sink",
        _ => "unknown",
    };
    let phase = match result.stage {
        Startup => "startup",
        Service => "runtime",
        Shutdown => "shutdown",
    };
    var event = quill::Ev {
        fmt: logger.cfg.format,
        color: logger.use_color,
        body: [],
    };
    event.text("cause", cause);
    event.text("phase", phase);
    event.text("reason", cause);
    if result.system_error != 0 {
        event.int("system_error", result.system_error);
    }
    deliver_server_diagnostic(destination, quill::ERROR, "server failure", event.body);
}

fn finish_server_log(options: ServerOptions&, result: ServerResult, outer: bool, owned: bool) {
    if outer {
        report_server_failure_to_destination(error_destination(options), result);
    }
    if owned {
        quill::close(options.resolved_logger);
    }
    if outer && options.owned_access_log_registry {
        silly_transport::access_log_registry_close(options.access_log_registry);
        options.access_log_registry = 0;
        options.owned_access_log_registry = false;
    }
}
