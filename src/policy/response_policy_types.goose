namespace silly;

import .compression.compression_types;
import .cors_types;
import .header_rewrite.header_rewrite_types;
import src.response.response;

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
    compress_declared: bool = false,
    min_size_declared: bool = false,
    compression: CompressionOptions = CompressionOptions {
    },
}
const EMPTY_RESPONSE_POLICIES: ResponsePolicyEntry[0] = [];

struct ResponsePolicyState {
    rewrite_leaf: i64 = -1,
    rewrite_final: HeaderRewriteProgram = HeaderRewriteProgram {
    },
    rewrite_early: HeaderRewriteProgram = HeaderRewriteProgram {
    },
    emit_request_errors: bool = true,
    server_timing: ServerTiming = ServerTiming.Off,
    error: ResponseError = ResponseError.None,
    error_policy: i64 = 0,
    cors: CorsDecision = CorsDecision {
    },
    allow: u8[..512] = [],
    method_not_allowed: bool = false,
}

struct FlatResponsePolicyState {
    emit_request_errors: bool = true,
    server_timing: ServerTiming = ServerTiming.Off,
    error: ResponseError = ResponseError.None,
    error_policy: i64 = 0,
    cors: CorsDecision = CorsDecision {
    },
    allow: u8[..512] = [],
    method_not_allowed: bool = false,
}
