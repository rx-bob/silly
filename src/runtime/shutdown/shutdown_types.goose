namespace silly;

import quill from "../../../vendors/quill";

import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.server_errors;

enum DrainStatus {
    None,
    Complete,
    Incomplete,
    Failed,
}

struct RuntimeWorker {
    thread: i64 = -1,
    monitor: i64 = -1,
    reader: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    writer: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    ready: bool = false,
    status_prepared: bool = false,
    status_modules: i64 = 0,
    status_duration_stats: bool = false,
    server_timing_enabled: bool = false,
    exited: bool = false,
    terminal_reported: bool = false,
    aborted: bool = false,
}

struct RuntimeExit {
    thread: i64,
    lane: bool,
    index: i64,
    ok: bool,
}

struct ShutdownHandle {
    status_mailboxes: bool = false,
    owned_log: bool = false,
    report_log: bool = false,
    logger: quill::Logger = DISABLED_LOGGER,
    error_logger: quill::Logger = DISABLED_LOGGER,
    access_log_registry: i64 = 0,
    owned_access_log_registry: bool = false,
    error_log_sink: i64 = 0,
    tls_provider: i64[4] = [0; 4],
    tls_context: i64[4] = [0; 4],
    active: bool = false,
    epoch: i64 = 0,
    ticket: i64 = 0,
    workers: RuntimeWorker[4] = [RuntimeWorker {
        }; 4],
    lanes: RuntimeWorker[4] = [RuntimeWorker {
        }; 4],
    worker_count: i64 = 0,
    lane_count: i64 = 0,
    lanes_stopping: bool = false,
    accept_capacity: i64 = 0,
    task_capacity: i64 = 0,
    reply_capacity: i64 = 0,
    reports_reader: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    reports_writer: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    unrecovered_owners: u8 = 0,
    prior_ok: bool = true,
    prior_error: ServerError = ServerError.None,
    prior_stage: ServerStage = ServerStage.Service,
    prior_system_error: i32 = 0,
    prior_route_issue: RouteIssue = RouteIssue {
    },
    prior_hook_failure: HookResult = HookResult.Ok,
}
