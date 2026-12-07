namespace silly;

import quill from "../../../vendors/quill";

import src.server.connection.server_errors;

const DEFAULT_SERVER_LOG = quill::Config {
    output: quill::Output.Stderr,
    async:  true,
    ..
};
const DISABLED_LOGGER = quill::Logger {
    cfg: quill::Config {
        level: quill::OFF,
        ..
    },
    use_color: false,
    fd:        -1,
    ctx:       "",
    ..
};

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
}

fn resolve_error_log(options: ServerOptions&) {
    match options.error_log {
        Inherit => {
            options.resolved_error_logger = options.resolved_logger;
        },
        Borrowed borrowed => {
            options.resolved_error_logger = borrowed.logger;
        },
    }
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
                let sink = quill::quill_sink_open_rotating(logger.fd, file.path,
                    file.max_bytes, file.keep, daily, 0, logger.cfg.queue);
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
            cfg:       cfg,
            use_color: false,
            fd:        -1,
            ctx:       "",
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

struct ServerOptions {
    log_config:            quill::Config = DEFAULT_SERVER_LOG,
    log_selection:         ServerLog     = ServerLog.Configured,
    resolved_logger:       quill::Logger = DISABLED_LOGGER,
    log_resolved:          bool          = false,
    error_log:             ErrorLog      = ErrorLog.Inherit,
    resolved_error_logger: quill::Logger = DISABLED_LOGGER,
    listener_tls_provider: i64[4]        = [0; 4],
    listener_tls_context:  i64[4]        = [0; 4],
    tls_provider:          i64           = 0,
    tls_context:           i64           = 0,
    address:               const u8[:]   = "127.0.0.1",
    port:                  i32           = 8081,
    limits: Limits = Limits {
    },
    connections_max:         i64 = 16,
    response_head_bytes_max: i64 = 64 * 1024,
    buffer_bytes_max:        i64 = 512 * 1024 * 1024,
    work_bytes_per_turn:     i64 = 64 * 1024,
    accepts_per_turn:        i64 = 16,
    dispatches_per_turn:     i64 = 16,
    idle_timeout_ms:         i64 = 30000,
    handshake_timeout_ms:    i64 = 10000,
    handshakes_max:          i64 = 1,
    head_timeout_ms:         i64 = 30000,
    body_timeout_ms:         i64 = 30000,
    write_timeout_ms:        i64 = 30000,
    poll_timeout_ms:         i32 = 100,
    body_limits: BodyLimits = BodyLimits {
    },
    body_read_bytes_max: i64 = 16384,
    route_limits: RouteLimits = RouteLimits {
    },
}

struct ServerResult {
    ok:           bool,
    error:        ServerError = ServerError.None,
    stage:        ServerStage = ServerStage.Service,
    message:      const u8[:] = "",
    system_error: i32         = 0,
    route_issue: RouteIssue = RouteIssue {
    },
    hook_failure: HookResult  = HookResult.Ok,
    drain:        DrainStatus = DrainStatus.None,
    pending: ShutdownHandle = ShutdownHandle {
    },
    unrecovered_owners: u8 = 0,
}

fn valid_server_options(options: ServerOptions) -> bool {
    if (options.tls_provider == 0) != (options.tls_context == 0) {
        return false;
    }
    if !valid(options.limits) || !valid_body_limits(options.body_limits)
        || options.body_read_bytes_max <= 0 || options.port < 0 || options.port > 65535 {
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
    if options.tls_provider != 0 {
        remaining -= TLS_SESSION_BYTES;
    }
    return server_read_bytes(options) <= remaining;
}

fn server_read_bytes(options: ServerOptions) -> i64 {
    return if options.body_read_bytes_max < options.work_bytes_per_turn {
        options.body_read_bytes_max
    } else {
        options.work_bytes_per_turn
    };
}

fn report_server_failure(logger: const quill::Logger&, result: ServerResult) {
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
        _ => "unknown",
    };
    let phase = match result.stage {
        Startup => "startup",
        Service => "runtime",
        Shutdown => "shutdown",
    };
    logger.error("server failure") {
        event =>
        event.text("cause", cause);
        event.text("phase", phase);
        event.text("reason", cause);
        if result.system_error != 0 {
            event.int("system_error", result.system_error as i64);
        }
    };
}

fn finish_server_log(options: ServerOptions&, result: ServerResult, outer: bool, owned: bool) {
    if outer {
        report_server_failure(options.resolved_error_logger, result);
    }
    if owned {
        quill::close(options.resolved_logger);
    }
}
