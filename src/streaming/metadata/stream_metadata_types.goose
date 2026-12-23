namespace silly;

import src.files.mime.mime_types;

struct StreamMetadata {
    ready: bool = false,
    proxy_timing_early: ProxyTimingFacts = ProxyTimingFacts {
    },
    proxy_timing_completed: ProxyTimingFacts = ProxyTimingFacts {
    },
    trailer_count: i64 = 0,
    trailer_limit_count: i64 = 0,
    trailer_limit_bytes: i64 = 0,
    close: bool = false,
    replace_headers: bool = false,
    upstream: bool = false,
    header_fields: HeaderField[..128] = [],
    header_bytes: u8[..16384] = [],
    status: i32 = 200,
    representation_length: i64 = -1,
    suppress_content_range: bool = false,
    suppress_content_encoding: bool = false,
    content_encoding: u8[..16] = [],
    vary_accept_encoding: bool = false,
    location: u8[..8192] = [],
    content_range: u8[..128] = [],
    content_type: u8[..512] = [],
    accept_ranges: bool = false,
    etag: u8[..256] = [],
    last_modified: u8[..29] = [],
    proxy_telemetry: AccessProxyTelemetry = AccessProxyTelemetry {
    },
    mime_compressible: bool = false,
    mime_priority: MimePriority = MimePriority.Normal,
    mime_compressible_known: bool = false,
}
