namespace silly;

import quill from "../../../vendors/quill";

import src.http.response.response_identity_options;
import src.http2.session.streams;
import src.observability.status.options;
import src.request.headers.headers;
import src.server.connection.server_errors;
import src.server.core.server_diagnostics;
import src.server.core.server_http2_options;
import src.tunnel.tunnel_types;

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
    graceful_shutdown_timeout_ms: i64 = 0,
    dos_delay_ms: i64 = 100,
    enable_connect_protocol: bool = false,
}

struct BufferSizeResult {
    ok: bool,
    bytes: i64 = 0,
}

enum ListenerProtocols {
    Http1,
    Http1AndHttp2 {
        tls_provider: i64 = 0,
        allow_h2c_upgrade: bool = true,
        limits: Http2Limits = Http2Limits {
        },
    },
}

struct ServerOptions {
    status_modules: i64 = 0,
    status_duration_stats: bool = false,
    server_timing_enabled: bool = false,
    response_identity: ResponseIdentityOptions = ResponseIdentityOptions {
    },
    status_owner: i64 = 0,
    status_expected: i64 = 1,
    status_listener_count: i64 = 1,
    status_epoch: i64 = 0,
    status_started: i64 = -1,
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
    send_informational: SendInformational = SendInformational.ExceptH1,
    protocols: ListenerProtocols = ListenerProtocols.Http1,
    http2_test_observations: bool = false,
    listener_protocols: ListenerProtocols[4] = [ListenerProtocols.Http1; 4],
    listener_tls_provider: i64[4] = [0; 4],
    listener_tls_context: i64[4] = [0; 4],
    listener_proxy_protocol: bool[4] = [false; 4],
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
    tunnel: TunnelOptions = TunnelOptions {
    },
    http3_config: i64 = 0,
}

struct ListenerConfig {
    protocols: ListenerProtocols = ListenerProtocols.Http1,
    tls_provider: i64 = 0,
    tls_context: i64 = 0,
    proxy_protocol: bool = false,
}

fn configure_listener(options: ServerOptions&, index: i64, config: ListenerConfig) {
    if index < 0 || index >= 4 {
        return;
    }
    options.listener_protocols[index] = config.protocols;
    options.listener_tls_provider[index] = config.tls_provider;
    options.listener_tls_context[index] = config.tls_context;
    options.listener_proxy_protocol[index] = config.proxy_protocol;
    if index == 0 {
        options.protocols = config.protocols;
        options.tls_provider = config.tls_provider;
        options.tls_context = config.tls_context;
    }
}

fn listener_proxy_protocol_enabled(options: ServerOptions, listener_id: i64) -> bool {
    return listener_id >= 0 && listener_id < 4 && options.listener_proxy_protocol[listener_id];
}

fn listener_tls_provider_for(options: ServerOptions, listener_id: i64) -> i64 {
    if listener_id >= 0 && listener_id < 4 && options.listener_tls_provider[listener_id] != 0 {
        return options.listener_tls_provider[listener_id];
    }
    return server_tls_provider(options);
}

fn listener_tls_context_for(options: ServerOptions, listener_id: i64) -> i64 {
    if listener_id >= 0 && listener_id < 4 && options.listener_tls_context[listener_id] != 0 {
        return options.listener_tls_context[listener_id];
    }
    return options.tls_context;
}

fn listener_protocols_for(options: ServerOptions, listener_id: i64) -> ListenerProtocols {
    if listener_id == 0 {
        return match options.protocols {
            Http1 => options.listener_protocols[0],
            Http1AndHttp2 => options.protocols,
        };
    }
    if listener_id > 0 && listener_id < 4 {
        return options.listener_protocols[listener_id];
    }
    return options.protocols;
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

fn valid_server_buffer_budget(options: ServerOptions) -> bool {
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
    return required.ok && required.bytes <= options.buffer_bytes_max;
}

fn valid_server_options(options: ServerOptions) -> bool {
    if !valid_header_value(options.response_identity.name) {
        return false;
    }
    if options.status_modules < 0 || (options.status_modules & STATUS_MASK_ALL) != options.status_modules
        || options.status_expected < 1 || options.status_expected > 4
        || options.status_owner < 0 || options.status_owner >= options.status_expected
        || options.status_listener_count < 1 || options.status_listener_count > 4 {
            return false;
    }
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
    if options.tunnel.max_tunnels < 0 || options.tunnel.io_timeout_ms <= 0 {
        return false;
    }
    if options.tunnel.enabled && options.tunnel.max_tunnels > 0
        && options.connections_max + options.tunnel.max_tunnels + 5 > silly_transport::POLL_MAX {
            return false;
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
    return valid_server_buffer_budget(options);
}

fn server_read_bytes(options: ServerOptions) -> i64 {
    return if options.body_read_bytes_max < options.work_bytes_per_turn {
        options.body_read_bytes_max
    } else {
        options.work_bytes_per_turn
    };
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
