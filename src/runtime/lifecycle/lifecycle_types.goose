namespace silly;

import src.runtime.execution.execution_types;
import src.runtime.lifecycle.timeout_types;
import src.server.connection.server_errors;

struct Owner {
    id: i64 = 0,
    lane: i64 = -1,
    serialized_name: u8[..64] = [],
}

fn is_serialized(owner: Owner, lane: u8[:]) -> bool {
    return owner.lane == 0 && owner.serialized_name.len > 0 && owner.serialized_name == lane;
}

enum HookResult {
    Ok,
    Failed {
        message: u8[..128],
    },
}

enum TransferOutcome {
    Pending,
    Delivered,
    Cancelled,
}
enum CompletionSelection {
    Unavailable,
    Matched,
    Generated,
    NotFound,
}
struct AuditRecord {
    request_id: u8[..128] = [],
    data: u8[..512] = [],
    request_payload: u8[..256] = [],
    response_payload: u8[..256] = [],
    request_truncated: bool = false,
    response_truncated: bool = false,
}
struct CompletionData {
    timeout: TimeoutKind = TimeoutKind.None,
    execution: ExecutionOutcome = ExecutionOutcome.None,
    listener_id: i64 = 0,
    scope: i64 = -1,
    route_id: i64 = -1,
    selection: CompletionSelection = CompletionSelection.Unavailable,
    method: u8[..32] = [],
    target: u8[..256] = [],
    method_truncated: bool = false,
    target_truncated: bool = false,
    status: i32 = 0,
    handler_ran: bool = false,
    handler_outcome: HandlerOutcome = HandlerOutcome.MissingResponse,
    transfer: TransferOutcome = TransferOutcome.Pending,
    wire_bytes: i64 = 0,
    system_error: i32 = 0,
    entered: u8 = 0,
    audit: AuditRecord = AuditRecord {
    },
}
enum CompletionRoute<R> {
    Unavailable,
    Application {
        route: R,
    },
    Generated,
    NotFound,
}
struct Completion<R> {
    route: CompletionRoute<R>,
    data: CompletionData,
}
enum Lifecycle<R> {
    Start {
        owner: Owner,
    },
    HandlerFinished {
        completion: Completion<R>,
    },
    TransferFinished {
        completion: Completion<R>,
    },
    Stop {
        owner: Owner,
    },
}

enum ServerEvent {
    Start,
    HandlerFinished {
        completion: CompletionData,
    },
    TransferFinished {
        completion: CompletionData,
    },
    Stop,
}
const EMPTY_ACCESS_HEADER_FIELDS: HeaderField[0] = [];
var empty_access_render_storage: u8[0] = [];

struct HookState {
    logger: quill::Logger = DISABLED_LOGGER,
    error_logger: quill::Logger = DISABLED_LOGGER,
    log_owner: i64 = -1,
    access_log_registry: i64 = 0,
    access_sink_ids: i64[ACCESS_LOG_SELECTION_MAX] = [0; ACCESS_LOG_SELECTION_MAX],
    error_log_sink: i64 = 0,
    access_input: const u8[:] = "",
    access_head_stride: i64 = 0,
    access_header_fields: const HeaderField[:] = EMPTY_ACCESS_HEADER_FIELDS,
    access_header_stride: i64 = 0,
    access_render_bytes: u8[:] = empty_access_render_storage,
    failure: HookResult = HookResult.Ok,
    failure_stage: ServerStage = ServerStage.Service,
}
