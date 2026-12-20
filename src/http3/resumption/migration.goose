namespace http3;

const H3_ADDR_LEN: i64 = 20;

enum H3MigrationAction {
    KeepActive,
    StartProbe,
    RejectPreHandshake,
    RejectDisabled,
    RejectLimit,
}

struct Http3MigrationPolicy {
    active_migration: bool = true,
    active_connection_id_limit: i64 = 8,
    amp_limit: i64 = 3,
    max_migrations_per_conn: i64 = 16,
}

struct H3MigrationState {
    handshake_completed: bool = false,
    active_peer: u8[20] = [0; 20],
    active_local: u8[20] = [0; 20],
    probing_active: bool = false,
    candidate_peer: u8[20] = [0; 20],
    candidate_local: u8[20] = [0; 20],
    probe_bytes_recv: i64 = 0,
    probe_bytes_sent: i64 = 0,
    migrations_completed: i64 = 0,
    failed_validations: i64 = 0,
}

fn h3_migration_policy_valid(p: Http3MigrationPolicy) -> bool {
    if p.active_connection_id_limit < 2 || p.active_connection_id_limit > 8 {
        return false;
    }
    if p.amp_limit < 1 || p.amp_limit > 3 {
        return false;
    }
    if p.max_migrations_per_conn < 1 || p.max_migrations_per_conn > 64 {
        return false;
    }
    return true;
}

fn h3_addr_equal(a: u8[:], b: u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn h3_copy_addr(dst: u8[20]&, src: u8[:]) {
    var i: i64 = 0;
    while i < dst.len {
        if i < src.len {
            dst[i] = src[i];
        } else {
            dst[i] = 0;
        }
        i += 1;
    }
}

fn h3_migration_init(peer: u8[:], local: u8[:]) -> H3MigrationState {
    var st = H3MigrationState {
    };
    h3_copy_addr(st.active_peer, peer);
    h3_copy_addr(st.active_local, local);
    return st;
}

fn h3_migration_on_handshake_complete(st: H3MigrationState&) {
    st.handshake_completed = true;
}

fn h3_migration_on_recv_path(
    st: H3MigrationState&,
    policy: Http3MigrationPolicy,
    peer: u8[:],
    local: u8[:],
    pkt_len: i64,
) -> H3MigrationAction {
    if h3_addr_equal(st.active_peer, peer) && h3_addr_equal(st.active_local, local) {
        return H3MigrationAction.KeepActive;
    }
    if !st.handshake_completed {
        return H3MigrationAction.RejectPreHandshake;
    }
    if !policy.active_migration {
        return H3MigrationAction.RejectDisabled;
    }
    if st.migrations_completed >= policy.max_migrations_per_conn {
        return H3MigrationAction.RejectLimit;
    }
    let recv_len: i64 = if pkt_len > 0 {
        pkt_len
    } else {
        0
    };
    if st.probing_active
        && h3_addr_equal(st.candidate_peer, peer)
        && h3_addr_equal(st.candidate_local, local) {
            st.probe_bytes_recv += recv_len;
            return H3MigrationAction.StartProbe;
    }
    st.probing_active = true;
    h3_copy_addr(st.candidate_peer, peer);
    h3_copy_addr(st.candidate_local, local);
    st.probe_bytes_recv = recv_len;
    st.probe_bytes_sent = 0;
    return H3MigrationAction.StartProbe;
}

fn h3_migration_probe_amp_clamp(
    st: H3MigrationState,
    policy: Http3MigrationPolicy,
    desired_len: i64,
) -> i64 {
    if desired_len <= 0 {
        return 0;
    }
    if !st.probing_active {
        return desired_len;
    }
    let max_allowed: i64 = policy.amp_limit * st.probe_bytes_recv;
    let remaining: i64 = max_allowed - st.probe_bytes_sent;
    if remaining <= 0 {
        return 0;
    }
    if desired_len > remaining {
        return remaining;
    }
    return desired_len;
}

fn h3_migration_on_probe_sent(st: H3MigrationState&, sent_len: i64) {
    if st.probing_active && sent_len > 0 {
        st.probe_bytes_sent += sent_len;
    }
}

fn h3_migration_on_validation_result(
    st: H3MigrationState&,
    success: bool,
    validated_peer: u8[:],
    validated_local: u8[:],
) {
    st.probing_active = false;
    st.probe_bytes_recv = 0;
    st.probe_bytes_sent = 0;
    if success {
        h3_copy_addr(st.active_peer, validated_peer);
        h3_copy_addr(st.active_local, validated_local);
        st.migrations_completed += 1;
    } else {
        st.failed_validations += 1;
    }
}
