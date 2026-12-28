namespace silly;

import quill from "../../../vendors/quill";

import src.fastcgi.wire.fastcgi_decode;
import src.fastcgi.wire.fastcgi_response_head;
import src.fastcgi.wire.fastcgi_wire_types;
import src.transport.listen_endpoints;
import src.transport.transport;

const FCGI_POOL_CAP: i64 = 64;

enum FastCgiPhase {
    Init,
    Connecting,
    Streaming,
    ErrorReply,
    Done,
}

struct FastCgiOptions {
    endpoint: FastCgiEndpoint = FastCgiEndpoint {
    },
    endpoint_id: i32 = 0,
    io_timeout_ms: i64 = 30000,
    keepalive_timeout_ms: i64 = 0,
    poll_interval_ms: i64 = 1,
    pending_bytes_max: i64 = 4096,
    script_name: u8[..256] = [],
    path_info: u8[..256] = [],
    script_filename: u8[..512] = [],
    document_root: u8[..512] = [],
    server_software: u8[..64] = [],
    send_delegated_uri: bool = false,
}

struct FastCgiIdleSlot {
    active: bool = false,
    endpoint_id: i32 = 0,
    fd: i32 = -1,
    idle_since_ms: i64 = 0,
}

struct FastCgiPool {
    slots: FastCgiIdleSlot[..64] = [],
    closed_count: i64 = 0,
    reused_count: i64 = 0,
}

struct FastCgiTransfer {
    phase: FastCgiPhase = FastCgiPhase.Init,
    endpoint: FastCgiEndpoint = FastCgiEndpoint {
    },
    endpoint_id: i32 = 0,
    fd: i32 = -1,
    reused_conn: bool = false,
    retried_conn: bool = false,
    request_id: u16 = 1,
    io_timeout_ms: i64 = 30000,
    keepalive_timeout_ms: i64 = 0,
    poll_interval_ms: i64 = 1,
    pending_bytes_max: i64 = 4096,
    keep_conn_requested: bool = false,
    tx_buf: u8[..24576] = [],
    tx_off: i64 = 0,
    rx_head: u8[..16384] = [],
    rx_body: u8[..8192] = [],
    rx_body_off: i64 = 0,
    stderr_buf: u8[..1024] = [],
    stderr_logged_bytes: i64 = 0,
    decoder: FcgiStreamDecoder = FcgiStreamDecoder {
    },
    head_parser: FcgiResponseHead = FcgiResponseHead {
    },
    logger: quill::Logger = quill::Logger {
        cfg: quill::Config {
            level: quill::OFF,
            ..
        },
        use_color: false,
        fd: -1,
        ..
    },
    start_ms: i64 = 0,
    last_activity_ms: i64 = 0,
    deadline_ms: i64 = 0,
    stdin_eof_sent: bool = false,
    stop_input: bool = false,
    input_ended: bool = false,
    published: bool = false,
    can_reuse: bool = false,
    early_stopped: bool = false,
    cl_mismatch: bool = false,
    failed: bool = false,
    is_head: bool = false,
    end_request_seen: bool = false,
    head_done: bool = false,
    rx_any_bytes: bool = false,
    content_length: i64 = -1,
    body_bytes_sent: i64 = 0,
    protocol_status: u8 = 0,
    error: FcgiError = FcgiError.None,
}

fn fcgi_copy_resolved(dst: u8[..64]&, src: const u8[:]) -> bool {
    dst.clear();
    if src.len == 0 || src.len > 64 {
        return false;
    }
    for i in 0..src.len {
        dst.push(src[i]);
    }
    return true;
}

fn fastcgi_resolve_endpoint(endpoint: FastCgiEndpoint&) -> bool {
    if endpoint.kind == FcgiEndpointKind.Unix {
        if endpoint.unix_path.len < 1 || endpoint.unix_path.len > 103 {
            return false;
        }
        for i in 0..endpoint.unix_path.len {
            if endpoint.unix_path[i] == 0 {
                return false;
            }
        }
        endpoint.resolved_addr.clear();
        return true;
    }
    if endpoint.host.len == 0 || endpoint.port == 0 {
        return false;
    }
    if silly_transport::valid_numeric_address(endpoint.host) {
        return fcgi_copy_resolved(endpoint.resolved_addr, endpoint.host);
    }
    let plan = silly_transport::resolve_endpoints(endpoint.host, endpoint.port, true);
    if plan.endpoints.len <= 0 {
        return false;
    }
    var buf: u8[64] = [0; 64];
    let n = silly_transport::endpoint_text(plan.endpoints[0], buf);
    if n <= 0 || n > 64 {
        return false;
    }
    return fcgi_copy_resolved(endpoint.resolved_addr, buf[0..n]);
}
