namespace silly;

import quill from "../../../vendors/quill";

import src.server.connection.server_errors;
import src.server.core.server_options;
import src.transport.transport;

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
