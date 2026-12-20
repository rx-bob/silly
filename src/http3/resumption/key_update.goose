namespace http3;

struct Http3KeyUpdatePolicy {
    packet_threshold: i64 = 0,
}

struct H3KeyUpdateState {
    handshake_completed: bool = false,
    key_phase: i64 = 0,
    update_pending: bool = false,
    packets_in_phase: i64 = 0,
    updates_completed: i64 = 0,
    backoff_busy: bool = false,
}

fn h3_key_update_policy_valid(p: Http3KeyUpdatePolicy) -> bool {
    return p.packet_threshold >= 0 && p.packet_threshold <= 100000000;
}

fn h3_key_update_init() -> H3KeyUpdateState {
    return H3KeyUpdateState {
    };
}

fn h3_key_update_on_handshake_complete(st: H3KeyUpdateState&) {
    st.handshake_completed = true;
}

fn h3_key_update_on_1rtt_sent(st: H3KeyUpdateState&, policy: Http3KeyUpdatePolicy) -> bool {
    st.packets_in_phase += 1;
    if st.handshake_completed
        && policy.packet_threshold > 0
        && !st.update_pending
        && st.packets_in_phase >= policy.packet_threshold
    {
        st.update_pending = true;
        return true;
    }
    return false;
}

fn h3_key_update_on_busy(st: H3KeyUpdateState&) {
    st.update_pending = true;
    st.backoff_busy = true;
}

fn h3_key_update_on_phase_flipped(st: H3KeyUpdateState&, new_phase: i64) {
    st.key_phase = new_phase & 1;
    st.packets_in_phase = 0;
    st.update_pending = false;
    st.backoff_busy = false;
    st.updates_completed += 1;
}
