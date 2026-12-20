namespace http3_migration_subject;

import silly from "../../../../";

struct MigrationProjection {
    handshake_completed: bool,
    active_migration: bool,
    active_path: i64,
    probing_active: bool,
    candidate_path: i64,
    probe_bytes_recv: i64,
    probe_bytes_sent: i64,
    amp_limit: i64,
    last_action: i64,
    key_phase: i64,
    packets_in_phase: i64,
    key_update_threshold: i64,
    update_pending: bool,
    updates_completed: i64,
    migrations_completed: i64,
    failed_validations: i64,
}

fn snapshot_migration(p: MigrationProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"handshake_completed\":", p.handshake_completed,
        ",\"active_migration\":", p.active_migration,
        ",\"active_path\":", p.active_path,
        ",\"probing_active\":", p.probing_active,
        ",\"candidate_path\":", p.candidate_path,
        ",\"probe_bytes_recv\":", p.probe_bytes_recv,
        ",\"probe_bytes_sent\":", p.probe_bytes_sent,
        ",\"amp_limit\":", p.amp_limit,
        ",\"last_action\":", p.last_action,
        ",\"key_phase\":", p.key_phase,
        ",\"packets_in_phase\":", p.packets_in_phase,
        ",\"key_update_threshold\":", p.key_update_threshold,
        ",\"update_pending\":", p.update_pending,
        ",\"updates_completed\":", p.updates_completed,
        ",\"migrations_completed\":", p.migrations_completed,
        ",\"failed_validations\":", p.failed_validations, "}}",
    );
}

fn emit_obs(out: u8[>..]&, label: const u8[:], action: const u8[:], payload: u8[>..]) {
    let line = str(label, "\t", action, "\t", payload, "\n");
    for b in line {
        out.push(b);
    }
}

fn action_to_i64(act: http3::H3MigrationAction) -> i64 {
    return match act {
        KeepActive => 0,
        StartProbe => 1,
        RejectPreHandshake => 2,
        RejectDisabled => 3,
        RejectLimit => 4,
    };
}

fn addr_to_path_id(addr: u8[:]) -> i64 {
    if addr.len == 0 {
        return 0;
    }
    if addr[0] == 1 {
        return 1;
    }
    if addr[0] == 2 {
        return 2;
    }
    return 0;
}

fn sync_proj(
    st: http3::H3MigrationState,
    ku: http3::H3KeyUpdateState,
    policy: http3::Http3MigrationPolicy,
    ku_policy: http3::Http3KeyUpdatePolicy,
    last_action: i64,
) -> MigrationProjection {
    return MigrationProjection {
        handshake_completed: st.handshake_completed,
        active_migration: policy.active_migration,
        active_path: addr_to_path_id(st.active_peer),
        probing_active: st.probing_active,
        candidate_path: if st.probing_active {
            addr_to_path_id(st.candidate_peer)
        } else {
            0
        },
        probe_bytes_recv: st.probe_bytes_recv,
        probe_bytes_sent: st.probe_bytes_sent,
        amp_limit: policy.amp_limit,
        last_action: last_action,
        key_phase: ku.key_phase,
        packets_in_phase: ku.packets_in_phase,
        key_update_threshold: ku_policy.packet_threshold,
        update_pending: ku.update_pending,
        updates_completed: ku.updates_completed,
        migrations_completed: st.migrations_completed,
        failed_validations: st.failed_validations,
    };
}

fn run_trace(out: u8[>..]&) {
    let p1: u8[4] = [1, 0, 0, 1];
    let p2: u8[4] = [2, 0, 0, 2];
    let l1: u8[4] = [10, 0, 0, 1];

    var policy = http3::Http3MigrationPolicy {
        active_migration: true,
        active_connection_id_limit: 8,
        amp_limit: 3,
        max_migrations_per_conn: 16,
    };
    assert(http3::h3_migration_policy_valid(policy));

    var ku_policy = http3::Http3KeyUpdatePolicy {
        packet_threshold: 2,
    };
    assert(http3::h3_key_update_policy_valid(ku_policy));

    var st = http3::h3_migration_init(p1, l1);
    var ku = http3::h3_key_update_init();

    emit_obs(out, "init", "[]", snapshot_migration(sync_proj(st, ku, policy, ku_policy, 0)));

    let pre_act = action_to_i64(http3::h3_migration_on_recv_path(st, policy, p2, l1, 1200));
    emit_obs(
        out,
        "pre_handshake_recv",
        "{\"name\":\"on_recv_path\",\"args\":[2,1200]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, pre_act)),
    );

    http3::h3_migration_on_handshake_complete(st);
    http3::h3_key_update_on_handshake_complete(ku);
    emit_obs(
        out,
        "handshake_complete",
        "{\"name\":\"on_handshake_complete\",\"args\":[]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, pre_act)),
    );

    policy.active_migration = false;
    emit_obs(
        out,
        "disable_migration",
        "{\"name\":\"set_active_migration\",\"args\":[false]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, pre_act)),
    );
    let dis_act = action_to_i64(http3::h3_migration_on_recv_path(st, policy, p2, l1, 1200));
    emit_obs(
        out,
        "disabled_recv",
        "{\"name\":\"on_recv_path\",\"args\":[2,1200]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, dis_act)),
    );

    policy.active_migration = true;
    emit_obs(
        out,
        "enable_migration",
        "{\"name\":\"set_active_migration\",\"args\":[true]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, dis_act)),
    );

    run_probe_trace(out, st, ku, policy, ku_policy);
}

fn run_probe_trace(
    out: u8[>..]&,
    st: http3::H3MigrationState&,
    ku: http3::H3KeyUpdateState&,
    policy: http3::Http3MigrationPolicy,
    ku_policy: http3::Http3KeyUpdatePolicy,
) {
    let p2: u8[4] = [2, 0, 0, 2];
    let l1: u8[4] = [10, 0, 0, 1];
    let probe_act = action_to_i64(http3::h3_migration_on_recv_path(st, policy, p2, l1, 100));
    emit_obs(
        out,
        "start_probe",
        "{\"name\":\"on_recv_path\",\"args\":[2,100]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, probe_act)),
    );

    let clamped = http3::h3_migration_probe_amp_clamp(st, policy, 1000);
    http3::h3_migration_on_probe_sent(st, clamped);
    emit_obs(
        out,
        "probe_sent",
        "{\"name\":\"on_probe_sent\",\"args\":[1000]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, probe_act)),
    );

    http3::h3_migration_on_validation_result(st, false, p2, l1);
    emit_obs(
        out,
        "validation_fail",
        "{\"name\":\"on_validation_result\",\"args\":[false,2]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, probe_act)),
    );

    let probe2_act = action_to_i64(http3::h3_migration_on_recv_path(st, policy, p2, l1, 1200));
    emit_obs(
        out,
        "start_probe_2",
        "{\"name\":\"on_recv_path\",\"args\":[2,1200]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, probe2_act)),
    );

    http3::h3_migration_on_validation_result(st, true, p2, l1);
    emit_obs(
        out,
        "validation_ok",
        "{\"name\":\"on_validation_result\",\"args\":[true,2]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, probe2_act)),
    );

    run_key_update_trace(out, st, ku, policy, ku_policy, probe2_act);
}

fn run_key_update_trace(
    out: u8[>..]&,
    st: http3::H3MigrationState,
    ku: http3::H3KeyUpdateState&,
    policy: http3::Http3MigrationPolicy,
    ku_policy: http3::Http3KeyUpdatePolicy,
    last_act: i64,
) {
    let _ = http3::h3_key_update_on_1rtt_sent(ku, ku_policy);
    emit_obs(
        out,
        "pkt_1rtt_1",
        "{\"name\":\"on_1rtt_sent\",\"args\":[]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, last_act)),
    );

    let trig = http3::h3_key_update_on_1rtt_sent(ku, ku_policy);
    assert(trig);
    emit_obs(
        out,
        "pkt_1rtt_2",
        "{\"name\":\"on_1rtt_sent\",\"args\":[]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, last_act)),
    );

    let trig2 = http3::h3_key_update_on_1rtt_sent(ku, ku_policy);
    assert(!trig2);
    emit_obs(
        out,
        "pkt_1rtt_3",
        "{\"name\":\"on_1rtt_sent\",\"args\":[]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, last_act)),
    );

    http3::h3_key_update_on_phase_flipped(ku, 1);
    emit_obs(
        out,
        "phase_flipped",
        "{\"name\":\"on_phase_flipped\",\"args\":[1]}",
        snapshot_migration(sync_proj(st, ku, policy, ku_policy, last_act)),
    );
}

fn generate_observations() -> u8[>..] {
    var out: u8[>..] = [];
    run_trace(out);
    return out;
}
