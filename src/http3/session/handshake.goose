namespace http3;

const H3_MIN_INITIAL_PACKET_BYTES: i64 = 1200;
const H3_MIN_HANDSHAKE_TIMEOUT_MS: i64 = 100;
const H3_RETRY_KEY_ROTATION_PERIOD_MS: i64 = 300000;

enum H3InitialAction {
    DropInvalid,
    DropBudget,
    AcceptDirect,
    SendRetry,
    VerifyToken,
}

struct Http3HandshakePolicy {
    retry_enabled: bool = false,
    amp_limit: i64 = 3,
    handshake_timeout_rtt_multiplier: i64 = 400,
    max_initial_handshake_packets: i64 = 1000,
    max_concurrent_handshakes: i64 = 64,
    retry_token_lifetime_ms: i64 = 10000,
}

struct Http3RetryKeyRing {
    active_secret: u8[32] = [0; 32],
    prev_secret: u8[32] = [0; 32],
    has_prev: bool = false,
    key_epoch: i64 = 0,
    rotation_start_ms: i64 = -1,
    prev_accept_end_ms: i64 = -1,
    rotation_period_ms: i64 = 300000,
    token_lifetime_ms: i64 = 10000,
}

struct H3HandshakeState {
    addr_validated: bool = false,
    bytes_recv: i64 = 0,
    bytes_sent: i64 = 0,
    initial_pkts: i64 = 0,
    handshake_started_ms: i64 = -1,
    completed: bool = false,
}

struct H3InitialProbe {
    active_handshakes: i64,
    active_conns: i64,
    max_conns: i64,
    is_initial: bool,
    pkt_len: i64,
    token_len: i64,
}

fn default_http3_handshake_policy() -> Http3HandshakePolicy {
    return Http3HandshakePolicy {
    };
}

fn h3_handshake_policy_valid(p: Http3HandshakePolicy) -> bool {
    if p.amp_limit < 1 || p.amp_limit > 3 {
        return false;
    }
    if p.handshake_timeout_rtt_multiplier < 1 || p.handshake_timeout_rtt_multiplier > 10000 {
        return false;
    }
    if p.max_initial_handshake_packets < 1 || p.max_initial_handshake_packets > 100000 {
        return false;
    }
    if p.max_concurrent_handshakes < 1 || p.max_concurrent_handshakes > 10000 {
        return false;
    }
    if p.retry_token_lifetime_ms < 1000 || p.retry_token_lifetime_ms > 600000 {
        return false;
    }
    return true;
}

fn h3_handshake_slot_available(
    active_handshakes: i64,
    max_handshakes: i64,
    active_conns: i64,
    max_conns: i64,
) -> bool {
    if active_handshakes < 0 || active_conns < 0 {
        return false;
    }
    if max_handshakes <= 0 || max_conns <= 0 {
        return false;
    }
    return active_handshakes < max_handshakes && active_conns < max_conns;
}

fn h3_handshake_classify_initial(policy: Http3HandshakePolicy, probe: H3InitialProbe) -> H3InitialAction {
    if !probe.is_initial || probe.pkt_len < H3_MIN_INITIAL_PACKET_BYTES {
        return H3InitialAction.DropInvalid;
    }
    if !h3_handshake_slot_available(
        probe.active_handshakes,
        policy.max_concurrent_handshakes,
        probe.active_conns,
        probe.max_conns,
    ) {
        return H3InitialAction.DropBudget;
    }
    if !policy.retry_enabled {
        return H3InitialAction.AcceptDirect;
    }
    if probe.token_len <= 0 {
        return H3InitialAction.SendRetry;
    }
    return H3InitialAction.VerifyToken;
}

fn h3_handshake_effective_timeout_ms(
    policy: Http3HandshakePolicy,
    idle_timeout_ms: i64,
    rtt_ms: i64,
) -> i64 {
    var scaled = H3_MIN_HANDSHAKE_TIMEOUT_MS;
    if rtt_ms > 0 && policy.handshake_timeout_rtt_multiplier > 0 {
        let product = rtt_ms * policy.handshake_timeout_rtt_multiplier;
        if product > scaled {
            scaled = product;
        }
    }
    if idle_timeout_ms > 0 && idle_timeout_ms < scaled {
        return idle_timeout_ms;
    }
    return scaled;
}

fn h3_handshake_amp_allows(
    bytes_recv: i64,
    bytes_sent: i64,
    next_len: i64,
    amp_limit: i64,
    addr_validated: bool,
) -> bool {
    if addr_validated {
        return true;
    }
    if bytes_recv < 0 || bytes_sent < 0 || next_len < 0 || amp_limit <= 0 {
        return false;
    }
    let budget = amp_limit * bytes_recv;
    if bytes_sent > budget {
        return false;
    }
    return next_len <= budget - bytes_sent;
}

fn h3_handshake_initial_pkt_allowed(initial_pkts: i64, max_initial_pkts: i64) -> bool {
    if initial_pkts < 0 || max_initial_pkts <= 0 {
        return false;
    }
    return initial_pkts < max_initial_pkts;
}

fn h3_retry_key_rotation_due(ring: Http3RetryKeyRing, now_ms: i64) -> bool {
    if now_ms < 0 {
        return false;
    }
    if ring.rotation_start_ms < 0 {
        return true;
    }
    return now_ms - ring.rotation_start_ms >= ring.rotation_period_ms;
}

fn h3_retry_key_zero(ring: Http3RetryKeyRing&) {
    var i: i64 = 0;
    while i < 32 {
        ring.prev_secret[i] = 0;
        i = i + 1;
    }
    ring.has_prev = false;
    ring.prev_accept_end_ms = -1;
}

fn h3_retry_key_rotate(ring: Http3RetryKeyRing&, new_secret: u8[32], now_ms: i64) {
    if ring.rotation_start_ms >= 0 {
        var i: i64 = 0;
        while i < 32 {
            ring.prev_secret[i] = ring.active_secret[i];
            i = i + 1;
        }
        ring.has_prev = true;
        ring.prev_accept_end_ms = now_ms + ring.token_lifetime_ms;
    }
    var j: i64 = 0;
    while j < 32 {
        ring.active_secret[j] = new_secret[j];
        j = j + 1;
    }
    ring.key_epoch = ring.key_epoch + 1;
    ring.rotation_start_ms = now_ms;
}

fn h3_retry_key_prev_valid(ring: Http3RetryKeyRing, now_ms: i64) -> bool {
    if !ring.has_prev || now_ms < 0 {
        return false;
    }
    return now_ms <= ring.prev_accept_end_ms;
}
