namespace silly;

enum ResponseFraming {
    None,
    Fixed,
    Chunked,
    Close,
}

struct ResponseWireOptions {
    http_minor: i32 = 1,
    request_method: const u8[:] = "GET",
    close: bool = true,
    representation_length: i64 = -1,
    stream_length: i64 = -1,
    timing_trailer: bool = false,
    timing_value: const u8[:] = "",
    http3_config: i64 = 0,
    orig_target: const u8[:] = "",
    orig_host: const u8[:] = "",
    delegated_host: const u8[:] = "",
}

struct ResponseWirePlan {
    error: ResponseError = ResponseError.None,
    framing: ResponseFraming = ResponseFraming.None,
    content_length: i64 = -1,
    body_bytes: i64 = 0,
    trailers: bool = false,
    informational: bool = false,
    close: bool = true,
}
