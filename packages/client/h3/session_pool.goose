namespace h3_session_pool;

const H3_MAX_SESSIONS: i64 = 64;
const H3_ORIGIN_MAX: i64 = 256;

enum H3SessionState {
    Free,
    Connecting,
    Ready,
    Draining,
    Dead,
}

enum H3FallbackReason {
    None,
    HandshakeFailure,
    Timeout,
    UdpUnreachable,
    AlpnMismatch,
    VersionFallback,
    PreHeaderReset,
    PostCommitError,
}

struct H3PartitionKey {
    backend_pool_id: i64,
    member: i64,
    origin: u8[256],
    origin_len: i64,
    tls_verify: bool,
    ca_hash: u64,
    ecn: bool,
}

struct H3SessionSlot {
    state: H3SessionState,
    key: H3PartitionKey,
    active_streams: i64,
    sess_max_streams: i64,
    peer_max_bidi: i64,
    goaway_stream_id: i64,
    forbid_idle: bool,
    idle_released_ms: i64,
    idle_expires_ms: i64,
}

struct H3SessionTable {
    slots: H3SessionSlot[64],
    sessions_created: i64,
    sessions_evicted: i64,
    streams_multiplexed: i64,
    session_overflows: i64,
}

struct H3AcquireResult {
    ok: bool,
    slot_id: i64,
    reused: bool,
    overflowed: bool,
    table: H3SessionTable,
}

struct H3GoawayResult {
    ok: bool,
    table: H3SessionTable,
}

struct H3ExpireResult {
    expired: i64,
    table: H3SessionTable,
}

fn h3_partition_key_new(
    backend_pool_id: i64,
    member: i64,
    origin: const u8[:],
    tls_verify: bool,
    ca_hash: u64,
    ecn: bool,
) -> H3PartitionKey {
    var buf: u8[256] = [0; 256];
    let n: i64 = origin.len;
    var copy_len: i64 = n;
    if copy_len > H3_ORIGIN_MAX {
        copy_len = H3_ORIGIN_MAX;
    }
    for i in copy_len {
        buf[i] = origin[i];
    }
    return H3PartitionKey {
        backend_pool_id: backend_pool_id,
        member: member,
        origin: buf,
        origin_len: copy_len,
        tls_verify: tls_verify,
        ca_hash: ca_hash,
        ecn: ecn,
    };
}

fn h3_partition_key_eq(a: H3PartitionKey, b: H3PartitionKey) -> bool {
    if a.backend_pool_id != b.backend_pool_id {
        return false;
    }
    if a.member != b.member {
        return false;
    }
    if a.tls_verify != b.tls_verify {
        return false;
    }
    if a.ca_hash != b.ca_hash {
        return false;
    }
    if a.ecn != b.ecn {
        return false;
    }
    if a.origin_len != b.origin_len {
        return false;
    }
    for i in a.origin_len {
        if a.origin[i] != b.origin[i] {
            return false;
        }
    }
    return true;
}

fn h3_empty_slot() -> H3SessionSlot {
    return H3SessionSlot {
        state: H3SessionState.Free,
        key: H3PartitionKey {
            backend_pool_id: 0,
            member: 0,
            origin: [0; 256],
            origin_len: 0,
            tls_verify: true,
            ca_hash: 0,
            ecn: false,
        },
        active_streams: 0,
        sess_max_streams: 0,
        peer_max_bidi: 0,
        goaway_stream_id: -1,
        forbid_idle: false,
        idle_released_ms: -1,
        idle_expires_ms: -1,
    };
}

fn h3_session_table_new() -> H3SessionTable {
    return H3SessionTable {
        slots: [h3_empty_slot(); 64],
        sessions_created: 0,
        sessions_evicted: 0,
        streams_multiplexed: 0,
        session_overflows: 0,
    };
}

fn h3_effective_stream_cap(req_max: i64, sess_max: i64, peer_max_bidi: i64) -> i64 {
    var cap: i64 = req_max;
    if sess_max < cap {
        cap = sess_max;
    }
    if peer_max_bidi < cap {
        cap = peer_max_bidi;
    }
    if peer_max_bidi > 0 && cap < 1 {
        cap = 1;
    }
    return cap;
}

fn h3_retire_slot(var slot: H3SessionSlot) -> H3SessionSlot {
    slot.state = H3SessionState.Free;
    slot.active_streams = 0;
    slot.sess_max_streams = 0;
    slot.peer_max_bidi = 0;
    slot.goaway_stream_id = -1;
    slot.forbid_idle = false;
    slot.idle_released_ms = -1;
    slot.idle_expires_ms = -1;
    return slot;
}

fn h3_slot_is_expired(slot: H3SessionSlot, forbid_idle: bool, now_ms: i64) -> bool {
    if slot.active_streams != 0 {
        return false;
    }
    if slot.state == H3SessionState.Dead {
        return true;
    }
    if forbid_idle || slot.forbid_idle {
        return true;
    }
    if slot.idle_expires_ms >= 0 && now_ms >= slot.idle_expires_ms {
        return true;
    }
    return false;
}

fn h3_session_expire_idle(var table: H3SessionTable, now_ms: i64) -> H3ExpireResult {
    var expired: i64 = 0;
    for i in H3_MAX_SESSIONS {
        if table.slots[i].state != H3SessionState.Free {
            if h3_slot_is_expired(table.slots[i], false, now_ms) {
                table.slots[i] = h3_retire_slot(table.slots[i]);
                expired += 1;
            }
        }
    }
    return H3ExpireResult {
        expired: expired,
        table: table,
    };
}

fn h3_session_try_reuse(
    var table: H3SessionTable,
    slot_id: i64,
    req_max_streams: i64,
) -> H3AcquireResult {
    let st: H3SessionState = table.slots[slot_id].state;
    if st != H3SessionState.Ready && st != H3SessionState.Connecting {
        return H3AcquireResult {
            ok: false,
            slot_id: -1,
            reused: false,
            overflowed: false,
            table: table,
        };
    }
    let eff_cap: i64 = h3_effective_stream_cap(
        req_max_streams,
        table.slots[slot_id].sess_max_streams,
        table.slots[slot_id].peer_max_bidi,
    );
    if table.slots[slot_id].active_streams >= eff_cap {
        return H3AcquireResult {
            ok: false,
            slot_id: -1,
            reused: false,
            overflowed: false,
            table: table,
        };
    }
    if table.slots[slot_id].active_streams > 0 {
        table.streams_multiplexed += 1;
    }
    table.slots[slot_id].active_streams += 1;
    table.slots[slot_id].idle_released_ms = -1;
    table.slots[slot_id].idle_expires_ms = -1;
    return H3AcquireResult {
        ok: true,
        slot_id: slot_id,
        reused: true,
        overflowed: false,
        table: table,
    };
}

fn h3_session_create_slot(
    var table: H3SessionTable,
    target_idx: i64,
    key: H3PartitionKey,
    req_max_streams: i64,
    forbid_idle: bool,
    matched_blocked: bool,
) -> H3AcquireResult {
    table.slots[target_idx] = H3SessionSlot {
        state: H3SessionState.Ready,
        key: key,
        active_streams: 1,
        sess_max_streams: req_max_streams,
        peer_max_bidi: req_max_streams,
        goaway_stream_id: -1,
        forbid_idle: forbid_idle,
        idle_released_ms: -1,
        idle_expires_ms: -1,
    };
    table.sessions_created += 1;
    if matched_blocked {
        table.session_overflows += 1;
    }
    return H3AcquireResult {
        ok: true,
        slot_id: target_idx,
        reused: false,
        overflowed: matched_blocked,
        table: table,
    };
}

fn h3_session_acquire(
    var table: H3SessionTable,
    key: H3PartitionKey,
    req_max_streams: i64,
    forbid_idle: bool,
    now_ms: i64,
) -> H3AcquireResult {
    var free_idx: i64 = -1;
    var oldest_idle_idx: i64 = -1;
    var oldest_idle_ms: i64 = 0;
    var matched_blocked: bool = false;

    for i in H3_MAX_SESSIONS {
        if table.slots[i].state == H3SessionState.Free {
            if free_idx < 0 {
                free_idx = i;
            }
            continue;
        }
        if h3_slot_is_expired(table.slots[i], forbid_idle, now_ms) {
            table.slots[i] = h3_retire_slot(table.slots[i]);
            if free_idx < 0 {
                free_idx = i;
            }
            continue;
        }
        if table.slots[i].active_streams == 0 {
            let rel: i64 = table.slots[i].idle_released_ms;
            if oldest_idle_idx < 0 || rel < oldest_idle_ms {
                oldest_idle_idx = i;
                oldest_idle_ms = rel;
            }
        }
        if h3_partition_key_eq(table.slots[i].key, key) {
            let reused = h3_session_try_reuse(table, i, req_max_streams);
            if reused.ok {
                return reused;
            }
            table = reused.table;
            matched_blocked = true;
        }
    }

    var target_idx: i64 = free_idx;
    if target_idx < 0 && oldest_idle_idx >= 0 {
        table.slots[oldest_idle_idx] = h3_retire_slot(table.slots[oldest_idle_idx]);
        table.sessions_evicted += 1;
        target_idx = oldest_idle_idx;
    }
    if target_idx < 0 {
        return H3AcquireResult {
            ok: false,
            slot_id: -1,
            reused: false,
            overflowed: matched_blocked,
            table: table,
        };
    }

    return h3_session_create_slot(table, target_idx, key, req_max_streams, forbid_idle, matched_blocked);
}

fn h3_session_on_goaway(var table: H3SessionTable, slot_id: i64, goaway_stream_id: i64) -> H3GoawayResult {
    if slot_id < 0 || slot_id >= H3_MAX_SESSIONS {
        return H3GoawayResult {
            ok: false,
            table: table,
        };
    }
    if table.slots[slot_id].state == H3SessionState.Ready {
        table.slots[slot_id].state = H3SessionState.Draining;
        table.slots[slot_id].goaway_stream_id = goaway_stream_id;
        return H3GoawayResult {
            ok: true,
            table: table,
        };
    }
    return H3GoawayResult {
        ok: false,
        table: table,
    };
}

fn h3_session_release(
    var table: H3SessionTable,
    slot_id: i64,
    ok: bool,
    keepalive_ms: i64,
    now_ms: i64,
) -> H3SessionTable {
    if slot_id < 0 || slot_id >= H3_MAX_SESSIONS {
        return table;
    }
    if table.slots[slot_id].state == H3SessionState.Free {
        return table;
    }
    if table.slots[slot_id].active_streams > 0 {
        table.slots[slot_id].active_streams -= 1;
    }
    if table.slots[slot_id].active_streams == 0 {
        let st: H3SessionState = table.slots[slot_id].state;
        if table.slots[slot_id].forbid_idle
            || st == H3SessionState.Draining
            || st == H3SessionState.Dead
            || !ok
            || keepalive_ms <= 0 {
                table.slots[slot_id] = h3_retire_slot(table.slots[slot_id]);
        } else {
            table.slots[slot_id].idle_released_ms = now_ms;
            table.slots[slot_id].idle_expires_ms = now_ms + keepalive_ms;
        }
    }
    return table;
}

fn h3_fallback_allowed(
    pre_commit_safe: bool,
    body_bytes_sent: i64,
    reason: H3FallbackReason,
) -> bool {
    if !pre_commit_safe || body_bytes_sent != 0 {
        return false;
    }
    if reason == H3FallbackReason.HandshakeFailure {
        return true;
    }
    if reason == H3FallbackReason.Timeout {
        return true;
    }
    if reason == H3FallbackReason.UdpUnreachable {
        return true;
    }
    if reason == H3FallbackReason.AlpnMismatch {
        return true;
    }
    if reason == H3FallbackReason.VersionFallback {
        return true;
    }
    if reason == H3FallbackReason.PreHeaderReset {
        return true;
    }
    return false;
}
