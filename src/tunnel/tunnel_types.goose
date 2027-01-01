namespace silly;

import src.tunnel.connect.connect_dialer_types;

let TUNNEL_RING_CAP = 16384;
let EMPTY_TUNNEL_RING: u8[0] = [];
let EMPTY_TUNNEL_SLOTS: TunnelSlot[0] = [];

struct TunnelOptions {
    enabled: bool = false,
    max_tunnels: i64 = 0,
    io_timeout_ms: i64 = 30000,
}

struct TunnelRing {
    buf: u8[:] = EMPTY_TUNNEL_RING,
    head: i64 = 0,
    len: i64 = 0,
}

enum TunnelConnectPhase {
    Connected,
    Connecting,
    TlsHandshake,
}

struct TunnelAcceptOptions {
    status: i32 = 101,
    connect_pending: bool = false,
    tls_provider: i64 = 0,
    tls_context: i64 = 0,
    tls_session: i64 = 0,
    lease_id: i64 = 0,
}

struct TunnelPumpParams {
    ds_events: i32 = 0,
    us_events: i32 = 0,
    budget: i64 = 0,
    io_timeout_ms: i64 = 0,
    now: i64 = 0,
}

struct TunnelAccept {
    selected: bool = false,
    status: i32 = 101,
    upstream: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    connect_pending: bool = false,
    tls_provider: i64 = 0,
    tls_context: i64 = 0,
    tls_session: i64 = 0,
    lease_id: i64 = 0,
}

struct TunnelSlot {
    active: bool = false,
    connection_index: i64 = -1,
    generation: u64 = 0,
    upstream: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    connect_phase: TunnelConnectPhase = TunnelConnectPhase.Connected,
    us_tls_provider: i64 = 0,
    us_tls_context: i64 = 0,
    us_tls_session: i64 = 0,
    us_tls_want: i32 = 0,
    us_tls_operation: i32 = 0,
    us_tls_write_len: i64 = 0,
    us_tls_write_identity: i64 = 0,
    us_tls_write_start: i64 = 0,
    us_tls_failure_code: i64 = 0,
    ds_to_us: TunnelRing = TunnelRing {
    },
    us_to_ds: TunnelRing = TunnelRing {
    },
    ds_eof: bool = false,
    us_eof: bool = false,
    ds_write_shutdown: bool = false,
    us_write_shutdown: bool = false,
    us_read_armed: bool = true,
    last_progress_ms: i64 = 0,
    lease_id: i64 = 0,
}

struct TunnelStorage {
    slots: TunnelSlot[:] = EMPTY_TUNNEL_SLOTS,
    ring_bytes: u8[:] = EMPTY_TUNNEL_RING,
    io_timeout_ms: i64 = 30000,
    connect_dialer: ConnectDialer = ConnectDialer {
    },
}

fn tunnel_ring_cap(ring: TunnelRing) -> i64 {
    return ring.buf.len;
}

fn tunnel_ring_len(ring: TunnelRing) -> i64 {
    return ring.len;
}

fn tunnel_ring_free(ring: TunnelRing) -> i64 {
    return ring.buf.len - ring.len;
}

fn tunnel_ring_empty(ring: TunnelRing) -> bool {
    return ring.len == 0;
}

fn tunnel_ring_full(ring: TunnelRing) -> bool {
    return ring.len >= ring.buf.len;
}

fn tunnel_ring_reset(ring: TunnelRing&) {
    ring.head = 0;
    ring.len = 0;
}

fn tunnel_ring_push(ring: TunnelRing&, data: const u8[:]) -> i64 {
    let cap = ring.buf.len;
    if cap <= 0 || data.len <= 0 || ring.len >= cap {
        return 0;
    }
    let count = min(data.len, cap - ring.len);
    let tail = (ring.head + ring.len) % cap;
    let first = min(count, cap - tail);
    for i in first {
        ring.buf[tail + i] = data[i];
    }
    let second = count - first;
    for i in second {
        ring.buf[i] = data[first + i];
    }
    ring.len += count;
    return count;
}

fn tunnel_ring_readable_first(ring: TunnelRing) -> u8[:] {
    if ring.len <= 0 || ring.buf.len <= 0 {
        return EMPTY_TUNNEL_RING;
    }
    let end = min(ring.buf.len, ring.head + ring.len);
    return ring.buf[ring.head..end];
}

fn tunnel_ring_readable_second(ring: TunnelRing) -> u8[:] {
    if ring.len <= 0 || ring.buf.len <= 0 {
        return EMPTY_TUNNEL_RING;
    }
    let first_len = min(ring.buf.len - ring.head, ring.len);
    let second_len = ring.len - first_len;
    if second_len <= 0 {
        return EMPTY_TUNNEL_RING;
    }
    return ring.buf[0..second_len];
}

fn tunnel_ring_consume(ring: TunnelRing&, count: i64) {
    if count <= 0 || ring.buf.len <= 0 {
        return;
    }
    let consumed = min(count, ring.len);
    ring.len -= consumed;
    if ring.len == 0 {
        ring.head = 0;
    } else {
        ring.head = (ring.head + consumed) % ring.buf.len;
    }
}

fn tunnel_ring_writable_first(ring: TunnelRing) -> u8[:] {
    let cap = ring.buf.len;
    if cap <= 0 || ring.len >= cap {
        return EMPTY_TUNNEL_RING;
    }
    let tail = (ring.head + ring.len) % cap;
    let end = if tail < ring.head {
        ring.head
    } else {
        cap
    };
    return ring.buf[tail..end];
}

fn tunnel_ring_commit(ring: TunnelRing&, count: i64) {
    if count <= 0 {
        return;
    }
    ring.len = min(ring.buf.len, ring.len + count);
}
