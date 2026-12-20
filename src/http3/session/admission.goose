namespace http3;

import src.http3.session.streams;

const H3_MAX_CONN_WINDOW: i64 = 67108864;
const H3_MAX_QUIC_CONNS: i64 = 128;

/// Flow-control and concurrency limits for an HTTP/3 connection.
struct H3FlowLimits {
    max_streams_bidi: i64 = 100,
    input_window_size: i64 = 262144,
    conn_window_size: i64 = 1048576,
    max_concurrent_streaming_requests: i64 = 1,
    max_running_requests: i64 = 16,
    max_quic_connections: i64 = 128,
    num_quic_threads: i64 = 1,
}

/// Per-stream admission permit and receive-credit state.
struct H3StreamPermit {
    generation: u64 = 0,
    active: bool = false,
    running_permit: bool = false,
    streaming_permit: bool = false,
    pending: bool = false,
    pending_streaming: bool = false,
    retained_bytes: i64 = 0,
    credit_owed: i64 = 0,
    closed: bool = false,
}

/// Connection-level admission, pending queue, and coupled receive-credit state.
struct H3AdmissionState {
    limits: H3FlowLimits = H3FlowLimits {
    },
    running_requests: i64 = 0,
    streaming_requests: i64 = 0,
    conn_retained_bytes: i64 = 0,
    conn_credit_owed: i64 = 0,
    pending_keys: H3StreamKey[..H3_MAX_STREAMS] = [],
    permits: H3StreamPermit[>..] = [],
}

/// Stream and connection receive-window credit deltas to emit.
struct H3CreditGrant {
    stream_delta: i64 = 0,
    conn_delta: i64 = 0,
}

/// Worker and connection quota reservation for QUIC without reducing TCP limits.
struct H3WorkerReservation {
    tcp_max_conns: i64 = 0,
    quic_conn_cap: i64 = 0,
    effective_workers: i64 = 1,
}

/// Derive connection-level receive window from stream window and max_streams_bidi.
fn h3_derive_conn_window_size(max_streams_bidi: i64, input_window_size: i64) -> i64 {
    let scaled = min(max_streams_bidi, 4) * input_window_size;
    return min(H3_MAX_CONN_WINDOW, max(input_window_size, scaled));
}

/// Initialize connection admission state with derived connection window.
fn h3_admission_init(adm: H3AdmissionState&, limits: H3FlowLimits) {
    adm.limits = limits;
    adm.limits.conn_window_size = h3_derive_conn_window_size(
        limits.max_streams_bidi, limits.input_window_size);
    adm.running_requests = 0;
    adm.streaming_requests = 0;
    adm.conn_retained_bytes = 0;
    adm.conn_credit_owed = 0;
    adm.permits.resize(0, H3StreamPermit {
    });
    adm.pending_keys.resize(0, H3StreamKey {
    });
}

fn h3_ensure_permit_slot(adm: H3AdmissionState&, key: H3StreamKey) -> bool {
    if key.slot < 0 {
        return false;
    }
    if key.slot >= adm.permits.len {
        adm.permits.resize(key.slot + 1, H3StreamPermit {
        });
    }
    if adm.permits[key.slot].generation != key.slot_generation {
        adm.permits[key.slot] = H3StreamPermit {
            generation: key.slot_generation,
        };
    }
    return true;
}

fn h3_permit_matches(adm: H3AdmissionState&, key: H3StreamKey) -> bool {
    return key.slot >= 0 && key.slot < adm.permits.len
        && adm.permits[key.slot].generation == key.slot_generation;
}

fn h3_remove_pending_key(adm: H3AdmissionState&, key: H3StreamKey) {
    var i: i64 = 0;
    while i < adm.pending_keys.len {
        let cur = adm.pending_keys[i];
        if cur.slot == key.slot && cur.slot_generation == key.slot_generation {
            var j = i;
            while j + 1 < adm.pending_keys.len {
                adm.pending_keys[j] = adm.pending_keys[j + 1];
                j += 1;
            }
            adm.pending_keys.resize(adm.pending_keys.len - 1, H3StreamKey {
            });
            return;
        }
        i += 1;
    }
}

/// Acquire running (and optional streaming) permits for a stream. Idempotent on duplicate acquire.
fn h3_acquire_permits(adm: H3AdmissionState&, key: H3StreamKey, streaming: bool) -> bool {
    if !h3_ensure_permit_slot(adm, key) {
        return false;
    }
    let p .= adm.permits[key.slot];
    if p.running_permit {
        return true;
    }
    if adm.running_requests >= adm.limits.max_running_requests {
        return false;
    }
    if streaming && adm.streaming_requests >= adm.limits.max_concurrent_streaming_requests {
        return false;
    }
    p.active = true;
    p.running_permit = true;
    adm.running_requests += 1;
    if streaming {
        p.streaming_permit = true;
        adm.streaming_requests += 1;
    }
    if p.pending {
        p.pending = false;
        p.pending_streaming = false;
        h3_remove_pending_key(adm, key);
    }
    return true;
}

/// Release only the streaming permit for a stream.
fn h3_release_streaming_permit(adm: H3AdmissionState&, key: H3StreamKey) {
    if !h3_permit_matches(adm, key) {
        return;
    }
    let p .= adm.permits[key.slot];
    if p.streaming_permit {
        p.streaming_permit = false;
        adm.streaming_requests -= 1;
    }
}

/// Release all permits and remove any pending queue entry for a stream. Idempotent.
fn h3_release_permits(adm: H3AdmissionState&, key: H3StreamKey) {
    if !h3_permit_matches(adm, key) {
        return;
    }
    h3_release_streaming_permit(adm, key);
    let p .= adm.permits[key.slot];
    if p.running_permit {
        p.running_permit = false;
        adm.running_requests -= 1;
    }
    p.active = false;
    if p.pending {
        p.pending = false;
        p.pending_streaming = false;
        h3_remove_pending_key(adm, key);
    }
}

/// Enqueue a stream in the pending admission queue.
fn h3_enqueue_pending(adm: H3AdmissionState&, key: H3StreamKey, streaming: bool) {
    if !h3_ensure_permit_slot(adm, key) {
        return;
    }
    let p .= adm.permits[key.slot];
    if !p.pending && adm.pending_keys.len < adm.pending_keys.cap {
        adm.pending_keys.push(key);
    }
    p.pending = true;
    p.pending_streaming = streaming;
}

/// Select the next eligible pending stream, allowing regular requests to bypass blocked streaming requests.
fn h3_next_pending(adm: H3AdmissionState&) -> H3StreamKey {
    if adm.running_requests >= adm.limits.max_running_requests {
        return H3StreamKey {
        };
    }
    var i: i64 = 0;
    while i < adm.pending_keys.len {
        let k = adm.pending_keys[i];
        if h3_permit_matches(adm, k) {
            let p = adm.permits[k.slot];
            if p.pending {
                if !p.pending_streaming
                    || adm.streaming_requests < adm.limits.max_concurrent_streaming_requests {
                        return k;
                }
            }
        }
        i += 1;
    }
    return H3StreamKey {
    };
}

/// Record received bytes retained in stream and connection buffers without emitting credit.
fn h3_credit_on_recv(adm: H3AdmissionState&, key: H3StreamKey, bytes: i64) {
    if bytes <= 0 || !h3_ensure_permit_slot(adm, key) {
        return;
    }
    adm.permits[key.slot].retained_bytes += bytes;
    adm.conn_retained_bytes += bytes;
}

/// Record consumed bytes, moving them from retained_bytes into credit_owed / conn_credit_owed.
fn h3_credit_on_consume(adm: H3AdmissionState&, key: H3StreamKey, bytes: i64) {
    if bytes <= 0 || !h3_permit_matches(adm, key) {
        return;
    }
    let p .= adm.permits[key.slot];
    let consumed = min(bytes, p.retained_bytes);
    p.retained_bytes -= consumed;
    adm.conn_retained_bytes -= min(consumed, adm.conn_retained_bytes);
    if !p.closed {
        p.credit_owed += consumed;
    }
    adm.conn_credit_owed += consumed;
}

/// Take batched stream and connection credit grants when threshold is met or force is true.
fn h3_credit_take_grant(adm: H3AdmissionState&, key: H3StreamKey, force: bool) -> H3CreditGrant {
    var grant = H3CreditGrant {
    };
    let stream_threshold = adm.limits.input_window_size / 2;
    if h3_permit_matches(adm, key) {
        let p .= adm.permits[key.slot];
        if !p.closed && p.credit_owed > 0 && (force || p.credit_owed >= stream_threshold) {
            grant.stream_delta = min(p.credit_owed, adm.limits.input_window_size);
            p.credit_owed -= grant.stream_delta;
        }
    }
    let conn_threshold = adm.limits.conn_window_size / 2;
    if adm.conn_credit_owed > 0
        && (force || adm.conn_credit_owed >= conn_threshold || grant.stream_delta > 0) {
            grant.conn_delta = min(adm.conn_credit_owed, adm.limits.conn_window_size);
            adm.conn_credit_owed -= grant.conn_delta;
    }
    return grant;
}

/// Release permits and refund unconsumed retained bytes into conn_credit_owed on stream close/reset.
fn h3_admission_release(adm: H3AdmissionState&, key: H3StreamKey) {
    h3_release_permits(adm, key);
    if !h3_permit_matches(adm, key) {
        return;
    }
    let p .= adm.permits[key.slot];
    if p.retained_bytes > 0 {
        adm.conn_retained_bytes -= min(p.retained_bytes, adm.conn_retained_bytes);
        adm.conn_credit_owed += p.retained_bytes;
        p.retained_bytes = 0;
    }
    p.credit_owed = 0;
    p.closed = true;
}

/// Compute QUIC worker reservation without reducing TCP max_connections.
fn h3_compute_worker_reservation(tcp_max_conns: i64, max_quic_conns: i64, num_quic_threads: i64,
    reuseport_lb_supported: bool) -> H3WorkerReservation {
        let quic_conn_cap = max(1, min(max_quic_conns, H3_MAX_QUIC_CONNS));
        let threads = max(1, num_quic_threads);
        let effective_workers = if reuseport_lb_supported {
            min(threads, quic_conn_cap)
        } else {
            1
        };
        return H3WorkerReservation {
            tcp_max_conns: tcp_max_conns,
            quic_conn_cap: quic_conn_cap,
            effective_workers: effective_workers,
        };
    }

/// Partition quic_conn_cap evenly across effective_workers so sum(quotas) == quic_conn_cap.
fn h3_worker_conn_quota(worker_idx: i64, effective_workers: i64, quic_conn_cap: i64) -> i64 {
    if effective_workers <= 1 {
        return max(1, quic_conn_cap);
    }
    if worker_idx < 0 || worker_idx >= effective_workers {
        return 0;
    }
    let base = quic_conn_cap / effective_workers;
    let rem = quic_conn_cap % effective_workers;
    if worker_idx < rem {
        return base + 1;
    }
    return base;
}
