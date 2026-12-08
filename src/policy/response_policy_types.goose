namespace silly;

import.cors_types;

enum ServerTiming {
    Off,
    On,
    Enforce,
}

enum RequestErrorLog {
    Inherit,
    On,
    Off,
}

struct ResponsePolicyEntry {
    prefix_start: i64,
    prefix_bytes: i64,
    scope: i64 = 0,
    error_policy: i64 = 0,
    timing_declared: bool = false,
    server_timing: ServerTiming = ServerTiming.Off,
    request_errors: RequestErrorLog = RequestErrorLog.Inherit,
    cors: CorsConfig = CorsConfig {
    },
}
const EMPTY_RESPONSE_POLICIES: ResponsePolicyEntry[0] = [];

struct ResponsePolicyState {
    emit_request_errors: bool = true,
    server_timing: ServerTiming = ServerTiming.Off,
    error: ResponseError = ResponseError.None,
    error_policy: i64 = 0,
    cors: CorsDecision = CorsDecision {
    },
    allow: u8[..512] = [],
    method_not_allowed: bool = false,
}
