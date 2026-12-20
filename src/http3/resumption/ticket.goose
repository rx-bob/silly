namespace http3;

const H3_MAX_TICKET_LIFETIME_S: i64 = 604800;
const H3_MAX_TICKET_LIFETIME_MS: i64 = 604800000;
const H3_MIN_TICKET_LIFETIME_MS: i64 = 1000;
const H3_TICKET_RING_CAP: i64 = 8;

struct Http3ResumptionPolicy {
    enabled: bool = true,
    allow_early_data: bool = false,
    ticket_lifetime_s: i64 = 3600,
    max_tickets: i64 = 4,
}

fn h3_resumption_policy_valid(p: Http3ResumptionPolicy) -> bool {
    if p.ticket_lifetime_s < 1 || p.ticket_lifetime_s > H3_MAX_TICKET_LIFETIME_S {
        return false;
    }
    if p.max_tickets < 0 || p.max_tickets > 16 {
        return false;
    }
    return true;
}

fn h3_ticket_count(policy: Http3ResumptionPolicy, resumed: bool) -> i64 {
    if !policy.enabled || policy.max_tickets <= 0 {
        return 0;
    }
    if resumed {
        return 1;
    }
    if policy.max_tickets < 2 {
        return policy.max_tickets;
    }
    return 2;
}

struct Http3TicketKey {
    active: bool = false,
    name: u8[16] = [0; 16],
    cipher: u8[32] = [0; 32],
    mac: u8[32] = [0; 32],
    start_ms: i64 = 0,
    issue_end_ms: i64 = 0,
    accept_end_ms: i64 = 0,
}

struct Http3TicketKeyRing {
    keys: Http3TicketKey[8] = [Http3TicketKey {
    }; 8],
    count: i64 = 0,
    epoch: i64 = 0,
    lifetime_ms: i64 = 0,
    current_start_ms: i64 = -1,
}

enum TicketSelectKind {
    None,
    Current,
    PreviousRenew,
}

fn h3_ticket_key_zero(key: Http3TicketKey&) {
    key.active = false;
    for i in 16 {
        key.name[i] = 0;
    }
    for i in 32 {
        key.cipher[i] = 0;
        key.mac[i] = 0;
    }
    key.start_ms = 0;
    key.issue_end_ms = 0;
    key.accept_end_ms = 0;
}

fn h3_ticket_ring_zero(ring: Http3TicketKeyRing&) {
    for i in 8 {
        h3_ticket_key_zero(ring.keys[i]);
    }
    ring.count = 0;
    ring.epoch = 0;
    ring.lifetime_ms = 0;
    ring.current_start_ms = -1;
}

fn h3_ticket_ring_init(ring: Http3TicketKeyRing&, lifetime_ms: i64) {
    h3_ticket_ring_zero(ring);
    ring.lifetime_ms = lifetime_ms;
}

fn h3_ticket_ring_rotation_due(ring: Http3TicketKeyRing, now_ms: i64) -> bool {
    if now_ms < 0 || ring.lifetime_ms < H3_MIN_TICKET_LIFETIME_MS || ring.lifetime_ms > H3_MAX_TICKET_LIFETIME_MS {
        return false;
    }
    if ring.count == 0 || ring.current_start_ms < 0 {
        return true;
    }
    if now_ms < ring.current_start_ms {
        return false;
    }
    let delta = (ring.lifetime_ms + 3) / 4;
    return now_ms - ring.current_start_ms >= delta;
}

fn h3_ticket_ring_rotate(
    ring: Http3TicketKeyRing&,
    name: const u8[:],
    cipher: const u8[:],
    mac: const u8[:],
    now_ms: i64,
) -> bool {
    if now_ms < 0 || ring.lifetime_ms < H3_MIN_TICKET_LIFETIME_MS || ring.lifetime_ms > H3_MAX_TICKET_LIFETIME_MS {
        return false;
    }
    if name.len != 16 || cipher.len != 32 || mac.len != 32 {
        return false;
    }
    var kept: i64 = 0;
    for i in ring.count {
        if ring.keys[i].active && now_ms < ring.keys[i].accept_end_ms {
            if kept != i {
                ring.keys[kept] = ring.keys[i];
            }
            kept = kept + 1;
        }
    }
    if kept >= H3_TICKET_RING_CAP {
        kept = H3_TICKET_RING_CAP - 1;
    }
    var idx = kept;
    while idx > 0 {
        ring.keys[idx] = ring.keys[idx - 1];
        idx = idx - 1;
    }
    for j in(kept + 1)..8 {
        h3_ticket_key_zero(ring.keys[j]);
    }
    let delta = (ring.lifetime_ms + 3) / 4;
    ring.keys[0].active = true;
    for i in 16 {
        ring.keys[0].name[i] = name[i];
    }
    for i in 32 {
        ring.keys[0].cipher[i] = cipher[i];
        ring.keys[0].mac[i] = mac[i];
    }
    ring.keys[0].start_ms = now_ms;
    ring.keys[0].issue_end_ms = now_ms + delta;
    ring.keys[0].accept_end_ms = now_ms + delta + ring.lifetime_ms;
    ring.count = kept + 1;
    ring.epoch = ring.epoch + 1;
    ring.current_start_ms = now_ms;
    return true;
}

fn h3_ticket_name_eq(a: const u8[16], b: const u8[:]) -> bool {
    if b.len != 16 {
        return false;
    }
    var diff: u8 = 0;
    for i in 16 {
        diff = diff | (a[i] ^ b[i]);
    }
    return diff == 0;
}

fn h3_ticket_ring_select(
    ring: Http3TicketKeyRing,
    now_ms: i64,
    name: const u8[:],
    issuing: bool,
) -> TicketSelectKind {
    if now_ms < 0 || name.len != 16 {
        return TicketSelectKind.None;
    }
    for i in ring.count {
        let key = ring.keys[i];
        if !key.active || !h3_ticket_name_eq(key.name, name) {
            continue;
        }
        if issuing {
            if now_ms >= key.start_ms && now_ms < key.issue_end_ms && i == 0 {
                return TicketSelectKind.Current;
            }
            return TicketSelectKind.None;
        }
        if now_ms < key.start_ms || now_ms >= key.accept_end_ms {
            return TicketSelectKind.None;
        }
        if i == 0 && now_ms < key.issue_end_ms {
            return TicketSelectKind.Current;
        }
        return TicketSelectKind.PreviousRenew;
    }
    return TicketSelectKind.None;
}

struct H3SavedTransportParams {
    initial_max_streams_bidi: i64 = 0,
    initial_max_streams_uni: i64 = 0,
    initial_max_data: i64 = 0,
    initial_max_stream_data_bidi_local: i64 = 0,
    initial_max_stream_data_bidi_remote: i64 = 0,
    initial_max_stream_data_uni: i64 = 0,
    max_udp_payload_size: i64 = 1200,
    active_connection_id_limit: i64 = 2,
    disable_active_migration: bool = false,
}

fn h3_tp_0rtt_compatible(saved: H3SavedTransportParams, current: H3SavedTransportParams) -> bool {
    if current.initial_max_streams_bidi < saved.initial_max_streams_bidi {
        return false;
    }
    if current.initial_max_streams_uni < saved.initial_max_streams_uni {
        return false;
    }
    if current.initial_max_data < saved.initial_max_data {
        return false;
    }
    if current.initial_max_stream_data_bidi_local < saved.initial_max_stream_data_bidi_local {
        return false;
    }
    if current.initial_max_stream_data_bidi_remote < saved.initial_max_stream_data_bidi_remote {
        return false;
    }
    if current.initial_max_stream_data_uni < saved.initial_max_stream_data_uni {
        return false;
    }
    if current.max_udp_payload_size < saved.max_udp_payload_size {
        return false;
    }
    if current.active_connection_id_limit < saved.active_connection_id_limit {
        return false;
    }
    if current.disable_active_migration && !saved.disable_active_migration {
        return false;
    }
    return true;
}

enum H3ResumptionDecision {
    FullHandshake,
    Resume1Rtt,
    Resume1RttRenew,
    Resume0Rtt,
    Resume0RttRenew,
}

fn h3_resumption_evaluate(
    policy: Http3ResumptionPolicy,
    key_match: TicketSelectKind,
    scope_ok: bool,
    within_ttl: bool,
    tp_compat: bool,
) -> H3ResumptionDecision {
    if !policy.enabled || !scope_ok || !within_ttl || key_match == TicketSelectKind.None {
        return H3ResumptionDecision.FullHandshake;
    }
    let renew = key_match == TicketSelectKind.PreviousRenew;
    if policy.allow_early_data && tp_compat {
        if renew {
            return H3ResumptionDecision.Resume0RttRenew;
        }
        return H3ResumptionDecision.Resume0Rtt;
    }
    if renew {
        return H3ResumptionDecision.Resume1RttRenew;
    }
    return H3ResumptionDecision.Resume1Rtt;
}

enum H3EarlyDataVerdict {
    Allow,
    Reject425,
}

fn h3_bytes_eq_literal(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn h3_early_data_classify_method(
    policy: Http3ResumptionPolicy,
    method: const u8[:],
    is_0rtt: bool,
) -> H3EarlyDataVerdict {
    if !is_0rtt {
        return H3EarlyDataVerdict.Allow;
    }
    if !policy.enabled || !policy.allow_early_data {
        return H3EarlyDataVerdict.Reject425;
    }
    if h3_bytes_eq_literal(method, "GET")
        || h3_bytes_eq_literal(method, "HEAD")
        || h3_bytes_eq_literal(method, "OPTIONS") {
            return H3EarlyDataVerdict.Allow;
    }
    return H3EarlyDataVerdict.Reject425;
}
