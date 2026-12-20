namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import http3.conns;
import http3.dispatch;
import quic.provider;
import silly.src.http3.resumption.key_update;
import silly.src.http3.resumption.migration;

/// Tick 1-RTT key update counter on packet send and initiate key update if due.
fn h3_tick_key_update_on_send(
    provider: silly_quic_provider::QuicEngineVtable,
    slot: H3ConnSlot&,
    policy: http3::Http3KeyUpdatePolicy,
) {
    if http3::h3_key_update_on_1rtt_sent(slot.key_update, policy) {
        let rv = silly_quic_provider::provider_initiate_key_update(provider, slot.conn_id);
        if rv == silly_quic::QUIC_ERR_KEY_UPDATE_BUSY {
            http3::h3_key_update_on_busy(slot.key_update);
        }
    }
}

/// Flush all queued QUIC packets for a connection using per-packet ngtcp2 paths.
fn h3_flush_conn_pkts_path(
    target: H3DispatchTarget,
    table: H3ConnTable&,
    conn_id: i64,
) {
    let slot_idx = h3_conn_table_find(table, conn_id);
    var out_path: u8[40] = [0; 40];
    var written = silly_quic_provider::provider_write_pkt_path(
        target.provider, conn_id, target.out_pkt, out_path);
    while written > 0 {
        let _ = silly_quic::udp_send(
            target.udp_fd, target.out_pkt[..written], out_path[0..20], out_path[20..40]);
        if slot_idx >= 0 {
            h3_tick_key_update_on_send(
                target.provider, table.slots[slot_idx], table.key_update_policy);
        }
        written = silly_quic_provider::provider_write_pkt_path(
            target.provider, conn_id, target.out_pkt, out_path);
    }
}

/// Flush queued QUIC packets across all active connections in the table.
fn h3_flush_all_active_conns(target: H3DispatchTarget, table: H3ConnTable&) {
    for i in table.slots.len {
        if table.slots[i].active {
            h3_flush_conn_pkts_path(target, table, table.slots[i].conn_id);
        }
    }
}

/// Dispatch QUIC path validation and key update events to connection slot state.
fn h3_handle_migration_event(
    table: H3ConnTable&,
    ev: i64,
    ev_meta: const i64[:],
    ev_data: const u8[:],
) {
    let slot_idx = h3_conn_table_find(table, ev_meta[0]);
    if slot_idx < 0 {
        return;
    }
    if ev == silly_quic::QUIC_EV_PATH_VALIDATED {
        var vpeer: u8[20] = [0; 20];
        var vlocal: u8[20] = [0; 20];
        for i in 20 {
            vpeer[i] = ev_data[i];
            vlocal[i] = ev_data[20 + i];
            table.slots[slot_idx].peer[i] = ev_data[i];
            table.slots[slot_idx].local[i] = ev_data[20 + i];
        }
        http3::h3_migration_on_validation_result(
            table.slots[slot_idx].migration, true, vpeer, vlocal);
    } else if ev == silly_quic::QUIC_EV_PATH_FAILED {
        var fpeer: u8[20] = [0; 20];
        var flocal: u8[20] = [0; 20];
        http3::h3_migration_on_validation_result(
            table.slots[slot_idx].migration, false, fpeer, flocal);
    } else if ev == silly_quic::QUIC_EV_KEY_UPDATED {
        http3::h3_key_update_on_phase_flipped(
            table.slots[slot_idx].key_update, ev_meta[3]);
    }
}

/// Update slot resumption, migration, and key-update state on connection open.
fn h3_conn_open_mark_established(slot: H3ConnSlot&, is_early: bool, flags: i64) {
    slot.early_data_phase = is_early;
    if !is_early {
        slot.resumed = (flags & 1) != 0;
        slot.early_data_accepted = (flags & 2) != 0;
        http3::h3_migration_on_handshake_complete(slot.migration);
        http3::h3_key_update_on_handshake_complete(slot.key_update);
    }
}
