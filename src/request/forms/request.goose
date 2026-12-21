namespace silly;

import src.request.headers.header_index;
import src.request.headers.headers;
import src.server.proxy_protocol.types;

const EMPTY_REQUEST_HEADERS: HeaderView[0] = [];

struct FieldValue {
    present: bool = false,
    value: const u8[:] = "",
}

enum HttpVersion {
    Http10,
    Http11,
    Http2,
    Http3,
}

enum BodyError {
    Unavailable,
    Limit,
    InvalidFraming,
    Disconnected,
}

enum RequestBody {
    Buffered {
        bytes: const u8[:]
    },
    Streamed,
    Failed {
        error: BodyError
    },
}

struct Request {
    server_timing: ServerTiming = ServerTiming.Off,
    access_telemetry_mask: i64 = 0,
    listener_id: i64 = 0,
    client_addr: PeerAddress = PeerAddress {
    },
    actual_peer_addr: PeerAddress = PeerAddress {
    },
    dst_addr: PeerAddress = PeerAddress {
    },
    http_version: HttpVersion = HttpVersion.Http11,
    tls: bool = false,
    host: const u8[:] = "",
    host_selection: HostSelection = HostSelection {
    },
    route_id: i64 = -1,
    raw_suffix_start: i64 = -1,
    method: const u8[:],
    target: const u8[:],
    headers: const HeaderView[:] = EMPTY_REQUEST_HEADERS,
    header_index: const HeaderIndexEntry[:] = EMPTY_HEADER_INDEX,
    body_framing: BodyFraming = BodyFraming.None,
    body_state: RequestBody = RequestBody.Buffered {
        bytes: ""
    },
}

enum BodyView {
    Available {
        bytes: const u8[:]
    },
    Failed {
        error: BodyError
    },
}

enum RequestError {
    None,
    InvalidLimits,
    HeadLimit,
    HeaderCountLimit,
    HeaderBytesLimit,
    InvalidHeader,
    BodyLimit,
    BodyFailed,
}

fn validate_request(request: Request, head_bytes: i64, limits: Limits) -> RequestError {
    if !valid(limits) {
        return RequestError.InvalidLimits;
    }
    if head_bytes < 0 || head_bytes > limits.head_bytes_max {
        return RequestError.HeadLimit;
    }
    if request.headers.len > limits.header_count_max {
        return RequestError.HeaderCountLimit;
    }
    var remaining = limits.header_bytes_max;
    for field in request.headers {
        if field.name.len > remaining {
            return RequestError.HeaderBytesLimit;
        }
        remaining -= field.name.len;
        if field.value.len > remaining {
            return RequestError.HeaderBytesLimit;
        }
        remaining -= field.value.len;
        if !valid_header_name(field.name) || !valid_header_value(field.value) {
            return RequestError.InvalidHeader;
        }
    }
    match request.body_state {
        Buffered body => {
            if body.bytes.len > limits.body_bytes_max {
                return RequestError.BodyLimit;
            }
        },
        Failed _ => {
            return RequestError.BodyFailed;
        },
        Streamed => {
        },
    }
    return RequestError.None;
}

fn body_view(request: Request) -> BodyView {
    match request.body_state {
        Buffered body => {
            return BodyView.Available {
                bytes: body.bytes
            };
        },
        Streamed => {
            return BodyView.Failed {
                error: BodyError.Unavailable
            };
        },
        Failed failure => {
            return BodyView.Failed {
                error: failure.error
            };
        },
    }
}
