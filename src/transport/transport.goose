namespace silly_transport;

import src.transport.ticket_rotation;

let READ = 1;
let WRITE = 2;
let CLOSED = 4;
let ERROR = 8;
let POLL_MAX = 1024;

struct Descriptor {
    fd: i32 = -1,
}

enum IoStatus {
    Ready,
    WouldBlock,
    Interrupted,
    Closed,
    Invalid,
    SystemError,
}

struct IoResult {
    status: IoStatus,
    count: i64 = 0,
    error: i32 = 0,
}

struct OpenResult {
    status: IoStatus,
    descriptor: Descriptor = Descriptor {
    },
    error: i32 = 0,
}

struct PairResult {
    status: IoStatus,
    reader: Descriptor = Descriptor {
    },
    writer: Descriptor = Descriptor {
    },
    error: i32 = 0,
}

extern fn silly_native_listen(address: const u8[:], port: i32, backlog: i32) -> i64;

extern fn silly_native_valid_numeric_address(address: const u8[:]) -> i64;

extern fn silly_native_connect(address: const u8[:], port: i32) -> i64;

extern fn silly_native_connect_unix(path: const u8[:]) -> i64;

extern fn silly_native_shutdown_write(fd: i32) -> i64;

extern fn silly_native_finish_connect(fd: i32) -> i64;

extern fn silly_native_receive_buffer(fd: i32, bytes: i32) -> i64;

extern fn silly_native_accept(listener: i32) -> i64;

extern fn silly_native_close(fd: i32) -> i64;

extern fn silly_native_read(fd: i32, output: u8[:]) -> i64;

extern fn silly_native_write(fd: i32, head: const u8[:], body: const u8[:]) -> i64;

extern fn silly_native_poll(fds: const i32[:], interests: const i32[:], events: i32[:], timeout: i32) -> i64;

extern fn silly_native_clock() -> i64;

extern fn silly_native_pair(output: i32[:], send_buffer: i32) -> i64;

extern fn silly_native_port(fd: i32) -> i64;

extern fn silly_access_log_registry_create() -> i64;

extern fn silly_access_log_sink_open(registry: i64, path: const u8[:]) -> i64;

extern fn silly_access_log_registry_error(registry: i64) -> i32;

extern fn silly_access_log_sink_enqueue(registry: i64, sink: i64, record: const u8[:]) -> i32;

extern fn silly_access_log_registry_close(registry: i64);

fn listen(address: u8[:], port: i32, backlog: i32) -> OpenResult {
    return opened(silly_native_listen(address, port, backlog));
}

fn valid_numeric_address(address: const u8[:]) -> bool {
    return silly_native_valid_numeric_address(address) != 0;
}

fn connect(address: u8[:], port: i32) -> OpenResult {
    let raw = silly_native_connect(address, port);
    if raw >= 4294967296 {
        return OpenResult {
            status: IoStatus.WouldBlock,
            descriptor: Descriptor {
                fd: (raw - 4294967296) as i32,
            },
            ..
        };
    }
    return opened(raw);
}

fn connect_unix(path: const u8[:]) -> OpenResult {
    let raw = silly_native_connect_unix(path);
    if raw >= 4294967296 {
        return OpenResult {
            status: IoStatus.WouldBlock,
            descriptor: Descriptor {
                fd: (raw - 4294967296) as i32,
            },
            ..
        };
    }
    return opened(raw);
}

fn shutdown_write(descriptor: Descriptor) -> IoResult {
    return decoded(silly_native_shutdown_write(descriptor.fd));
}

fn finish_connect(descriptor: Descriptor) -> IoResult {
    return decoded(silly_native_finish_connect(descriptor.fd));
}

fn set_receive_buffer(descriptor: Descriptor, bytes: i32) -> IoResult {
    return decoded(silly_native_receive_buffer(descriptor.fd, bytes));
}

fn accept(listener: Descriptor) -> OpenResult {
    return opened(silly_native_accept(listener.fd));
}

fn close(descriptor: Descriptor&) -> IoResult {
    if descriptor.fd < 0 {
        return IoResult {
            status: IoStatus.Closed,
        };
    }
    let fd = descriptor.fd;
    descriptor.fd = -1;
    return decoded(silly_native_close(fd));
}

fn read(descriptor: Descriptor, output: u8[:]) -> IoResult {
    let raw = silly_native_read(descriptor.fd, output);
    if raw == 0 {
        return IoResult {
            status: IoStatus.Closed,
        };
    }
    return decoded(raw);
}

fn write_parts(descriptor: Descriptor, head: u8[:], body: u8[:]) -> IoResult {
    return decoded(silly_native_write(descriptor.fd, head, body));
}

fn poll(fds: i32[:], interests: i32[:], events: i32[:], timeout_ms: i32) -> IoResult {
    return decoded(silly_native_poll(fds, interests, events, timeout_ms));
}

fn monotonic_ms() -> IoResult {
    return decoded(silly_native_clock());
}

fn local_port(descriptor: Descriptor) -> IoResult {
    return decoded(silly_native_port(descriptor.fd));
}

fn wake_pair(send_buffer: i32 = 0) -> PairResult {
    var fds: i32[2] = [-1, -1];
    let result = decoded(silly_native_pair(fds, send_buffer));
    return PairResult {
        status: result.status,
        reader: Descriptor {
            fd: fds[0],
        },
        writer: Descriptor {
            fd: fds[1],
        },
        error: result.error,
    };
}

fn notify(descriptor: Descriptor) -> IoResult {
    return write_parts(descriptor, "", "x");
}

fn drain_wake(descriptor: Descriptor) -> IoResult {
    var bytes: u8[256] = [0; 256];
    return read(descriptor, bytes);
}

fn opened(raw: i64) -> OpenResult {
    let result = decoded(raw);
    var descriptor = Descriptor {
    };
    if result.status == IoStatus.Ready {
        descriptor.fd = result.count as i32;
    }
    return OpenResult {
        status: result.status,
        descriptor: descriptor,
        error: result.error,
    };
}

fn decoded(raw: i64) -> IoResult {
    if raw >= 0 {
        return IoResult {
            status: IoStatus.Ready,
            count: raw,
        };
    }
    let code = -raw;
    let kind = code % 256;
    let status = match kind {
        1 => IoStatus.WouldBlock,
        2 => IoStatus.Interrupted,
        3 => IoStatus.Closed,
        4 => IoStatus.Invalid,
        _ => IoStatus.SystemError,
    };
    return IoResult {
        status: status,
        error: (code / 256) as i32,
    };
}

extern fn silly_native_tls_create(provider: i64, context: i64, fd: i32) -> i64;

extern fn silly_native_tls_create_buffered(provider: i64, context: i64, fd: i32, prefix: const u8[:]) -> i64;

extern fn silly_native_tls_ticket_state(provider: i64, context: i64,
    state: silly_ticket_rotation::RotationState&) -> i64;

extern fn silly_native_tls_ticket_rotate(provider: i64, context: i64, expected: i64, start: i64,
    issue_end: i64, accept_end: i64) -> i64;

fn create_tls_session(provider: i64, context: i64, fd: i32) -> i64 {
    for attempt in 2 {
        var state = silly_ticket_rotation::RotationState {
        };
        if silly_native_tls_ticket_state(provider, context, state) == 0 {
            break;
        }
        let window = silly_ticket_rotation::next_window(state);
        if !window.due || silly_native_tls_ticket_rotate(provider, context, state.start, window.start,
            window.issue_end, window.accept_end) == 0 {
                break;
            }
    }
    return silly_native_tls_create(provider, context, fd);
}

fn create_tls_session_buffered(provider: i64, context: i64, fd: i32, prefix: const u8[:]) -> i64 {
    if prefix.len <= 0 {
        return create_tls_session(provider, context, fd);
    }
    for attempt in 2 {
        var state = silly_ticket_rotation::RotationState {
        };
        if silly_native_tls_ticket_state(provider, context, state) == 0 {
            break;
        }
        let window = silly_ticket_rotation::next_window(state);
        if !window.due || silly_native_tls_ticket_rotate(provider, context, state.start, window.start,
            window.issue_end, window.accept_end) == 0 {
                break;
            }
    }
    return silly_native_tls_create_buffered(provider, context, fd, prefix);
}

extern fn silly_native_tls_release(provider: i64, session: i64);

extern fn silly_native_tls_handshake(provider: i64, session: i64) -> i64;

extern fn silly_native_tls_read(provider: i64, session: i64, output: u8[:]) -> i64;

extern fn silly_native_tls_write(provider: i64, session: i64, input: const u8[:]) -> i64;

extern fn silly_native_tls_pending(provider: i64, session: i64) -> i64;

const TLS_PROTOCOL_MASK = 3;
const TLS_PROTOCOL_HTTP2 = 3;
const TLS_SCOPE_GUARD_BIT = 4;

extern fn silly_native_tls_protocol(provider: i64, session: i64) -> i64;

struct TlsTelemetry {
    version: u8[16],
    cipher: u8[64],
    cipher_bits: i64 = 0,
    session_reused: i64 = 0,
    session_id_hex: u8[65],
    server_name: u8[256],
    alpn: u8[32],
    ech_present: i64 = 0,
}

extern fn silly_native_tls_telemetry(provider: i64, session: i64, out: TlsTelemetry&) -> i64;

extern fn silly_native_tls_scope_guard(provider: i64, session: i64, listener: i64, scope: const u8[:]) -> i64;

extern fn silly_native_tls_inventory_fits(provider: i64, slots: i64) -> i32;

extern fn silly_native_tls_close(provider: i64, session: i64) -> i64;

extern fn silly_native_tls_offer_identity(input: const u8[:]) -> i64;

extern fn silly_native_tls_context_retain(provider: i64, context: i64) -> i64;

extern fn silly_native_tls_context_release(provider: i64, context: i64);

extern fn silly_native_access_clock() -> i64;

extern fn silly_native_access_timestamp(output: u8[:]) -> i64;

extern fn silly_native_access_peer(fd: i32, output: u8[:]) -> i64;

extern fn silly_native_access_wall_us() -> i64;

extern fn silly_native_access_strftime(wall_sec: i64, fmt: const u8[:], output: u8[:]) -> i64;

extern fn silly_native_access_tcp_info(fd: i32, cc_out: u8[:], stats: i64[:]) -> i64;

fn access_wall_us() -> i64 {
    return silly_native_access_wall_us();
}

fn access_strftime(wall_sec: i64, fmt: const u8[:], output: u8[:]) -> i64 {
    return silly_native_access_strftime(wall_sec, fmt, output);
}

fn access_tcp_info(fd: i32, cc_out: u8[:], stats: i64[:]) -> i64 {
    return silly_native_access_tcp_info(fd, cc_out, stats);
}

extern fn silly_native_peer_endpoint(fd: i32, fields: i32[:], bytes: u8[:]) -> i64;

extern fn silly_native_local_endpoint(fd: i32, fields: i32[:], bytes: u8[:]) -> i64;

fn peer_endpoint(descriptor: Descriptor, fields: i32[:], bytes: u8[:]) -> IoResult {
    return decoded(silly_native_peer_endpoint(descriptor.fd, fields, bytes));
}

fn local_endpoint(descriptor: Descriptor, fields: i32[:], bytes: u8[:]) -> IoResult {
    return decoded(silly_native_local_endpoint(descriptor.fd, fields, bytes));
}

fn access_log_registry_create() -> i64 {
    return silly_access_log_registry_create();
}

fn access_log_sink_open(registry: i64, path: const u8[:]) -> i64 {
    return silly_access_log_sink_open(registry, path);
}

fn access_log_registry_error(registry: i64) -> i32 {
    return silly_access_log_registry_error(registry);
}

fn access_log_sink_enqueue(registry: i64, sink: i64, record: const u8[:]) -> bool {
    return silly_access_log_sink_enqueue(registry, sink, record) != 0;
}

fn access_log_registry_close(registry: i64) {
    silly_access_log_registry_close(registry);
}
