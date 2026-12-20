namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import http3.conns;
import http3.dispatch;
import quic.provider;
import silly.src.http3.qpack.codec;
import silly.src.http3.qpack.decoder;
import silly.src.http3.qpack.encoder;
import silly.src.http3.qpack.table;
import silly.src.http3.session.options;
import silly.src.http3.session.streams;
import silly.src.http3.wire.control;
import silly.src.http3.wire.frames;
import silly.src.http3.wire.priority;
import silly.src.http3.wire.varints;

/// Flush bytes on a unidirectional stream and drain queued QUIC packets.
fn h3_flush_uni_stream(target: H3DispatchTarget, conn_id: i64,
    uni_stream_id: i64, bytes: const u8[:]) {
        if uni_stream_id < 0 || bytes.len == 0 {
            return;
        }
        var out_path: u8[40] = [0; 40];
        let st = silly_quic::QuicStreamTarget {
            conn_id: conn_id,
            stream_id: uni_stream_id,
            fin: false,
        };
        let n = silly_quic_provider::provider_write_stream_path(
            target.provider, st, bytes, target.out_pkt, out_path);
        if n > 0 {
            let _ = silly_quic::udp_send(
                target.udp_fd, target.out_pkt[..n], out_path[0..20], out_path[20..40]);
        }
        h3_flush_conn_pkts(target, conn_id);
    }

/// Compare two byte slices for equality.
fn h3_bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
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

/// Extract :method, :path, and priority from a decoded QpackFieldSection.
fn h3_extract_request_fields(table: H3ConnTable&, key: http3::H3StreamKey,
    qpack_out: http3_qpack::QpackFieldSection&) {
        for i in qpack_out.fields.len {
            let f = qpack_out.fields[i];
            let name = qpack_out.buf[f.name_off..f.name_off + f.name_len];
            let val = qpack_out.buf[f.value_off..f.value_off + f.value_len];
            if h3_bytes_eq(name, ":method") {
                table.stream_slots[key.slot].is_head = h3_bytes_eq(val, "HEAD");
                let mlen = min(val.len, 16);
                table.stream_slots[key.slot].req_method_len = mlen;
                for mj in mlen {
                    table.stream_slots[key.slot].req_method[mj] = val[mj];
                }
            } else if h3_bytes_eq(name, ":path") {
                table.stream_slots[key.slot].req_path.clear();
                let copy_len = min(val.len, 256);
                for j in copy_len {
                    table.stream_slots[key.slot].req_path.push(val[j]);
                }
            } else if h3_bytes_eq(name, "priority") {
                table.stream_slots[key.slot].req_priority =
                    http3_wire::h3_parse_priority_field(val);
            }
        }
    }

/// Clear blocked_headers for a stream slot and compact table.blocked_headers_buf if empty.
fn h3_clear_blocked_headers(table: H3ConnTable&, stream_slot: i64) {
    table.stream_slots[stream_slot].qpack_blocked = false;
    table.stream_slots[stream_slot].blocked_headers_off = 0;
    table.stream_slots[stream_slot].blocked_headers_len = 0;
    var any_blocked = false;
    for j in table.stream_slots.len {
        if table.stream_slots[j].occupied && table.stream_slots[j].qpack_blocked {
            any_blocked = true;
            break;
        }
    }
    if !any_blocked {
        table.blocked_headers_buf = [];
    }
}

struct H3UniTypeResult {
    stype: u64 = 0,
    off: i64 = 0,
}

struct H3PolledEvent {
    ev: i64,
    ev_meta: i64[:],
    ev_data: u8[:],
    now_ms: i64,
}

fn h3_try_unblock_qpack_streams(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
) {
    let prov = target.provider;
    let ufd = target.udp_fd;
    var pkt_buf: u8[2048] = [0; 2048];
    let conn_id = table.slots[slot_idx].conn_id;
    let max_size = table.slots[slot_idx].field_section_max as i64;
    for i in table.stream_slots.len {
        let st = table.stream_slots[i];
        if !st.occupied || st.conn_slot != slot_idx || !st.qpack_blocked {
            continue;
        }
        if st.qpack_ric > qdec_t.insert_count {
            continue;
        }
        var qpack_out = http3_qpack::qpack_field_section_init(max_size);
        var dec_instr: u8[>..] = [];
        let hdr_slice = table.blocked_headers_buf[
            st.blocked_headers_off..st.blocked_headers_off + st.blocked_headers_len];
        let status = http3_qpack::qpack_decoder_decode_section(
            qdec, qdec_t, st.stream_id, hdr_slice, qpack_out, dec_instr);
        if status == http3_qpack::QpackStatus.Blocked {
            continue;
        }
        let ct = H3DispatchTarget {
            provider: prov,
            udp_fd: ufd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        if status != http3_qpack::QpackStatus.Ok {
            h3_close_with_err(table, slot_idx, ct, http3::H3_ERR_QPACK_DECOMPRESSION_FAILED);
            return;
        }
        h3_clear_blocked_headers(table, i);
        table.stream_slots[i].headers_received = true;
        let key = http3::H3StreamKey {
            slot: i,
            slot_generation: st.generation,
        };
        h3_extract_request_fields(table, key, qpack_out);
        if table.stream_slots[i].received_in_0rtt {
            let mlen = table.stream_slots[i].req_method_len;
            let verdict = http3::h3_early_data_classify_method(
                table.resumption_policy,
                table.stream_slots[i].req_method[0..mlen],
                true,
            );
            if verdict == http3::H3EarlyDataVerdict.Reject425 {
                table.stream_slots[i].early_rejected_425 = true;
            }
        }
        if dec_instr.len > 0 {
            h3_flush_uni_stream(ct, conn_id, table.slots[slot_idx].qpack_dec_stream_id, dec_instr);
        }
        if table.stream_slots[i].fin_received && table.slots[slot_idx].active {
            table.stream_slots[i].ready_to_stage = true;
        }
    }
}

fn h3_apply_peer_qpack_settings(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    qenc: http3_qpack::QpackEncoder&,
    qenc_t: http3_qpack::QpackDynamicTable&,
) {
    let prov = target.provider;
    let ufd = target.udp_fd;
    let p_cap = table.slots[slot_idx].control.peer_settings.qpack_max_table_capacity as i64;
    let p_blk = table.slots[slot_idx].control.peer_settings.qpack_blocked_streams as i64;
    var enc_instr: u8[>..] = [];
    http3_qpack::qpack_encoder_apply_peer_settings(qenc, qenc_t, p_cap, p_blk, enc_instr);
    if enc_instr.len > 0 {
        var pkt_buf: u8[2048] = [0; 2048];
        let ct = H3DispatchTarget {
            provider: prov,
            udp_fd: ufd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        h3_flush_uni_stream(
            ct, table.slots[slot_idx].conn_id,
            table.slots[slot_idx].qpack_enc_stream_id, enc_instr);
    }
}

fn h3_process_control_chunk(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    chunk: const u8[:],
    sched: http3::H3PriorityScheduler&,
) -> bool {
    var pkt_buf: u8[2048] = [0; 2048];
    let ct = H3DispatchTarget {
        provider: target.provider,
        udp_fd: target.udp_fd,
        peer: table.slots[slot_idx].peer,
        local: table.slots[slot_idx].local,
        out_pkt: pkt_buf,
    };
    var got_settings = false;
    var off: i64 = 0;
    while off < chunk.len && table.slots[slot_idx].active {
        let st = http3_wire::frame_decoder_step(
            table.slots[slot_idx].control_dec, chunk[off..]);
        off = off + st.consumed;
        if st.status == http3_wire::FrameDecodeStatus.FrameTooLarge
            || st.status == http3_wire::FrameDecodeStatus.InvalidState {
                h3_close_with_err(table, slot_idx, ct, http3_wire::H3_FRAME_ERROR);
                return false;
        }
        if st.status == http3_wire::FrameDecodeStatus.Frame {
            let cres = http3_wire::control_on_frame(
                table.slots[slot_idx].control, st.header.kind, st.payload);
            if !cres.ok {
                h3_close_with_err(table, slot_idx, ct, cres.error_code);
                return false;
            }
            if cres.has_priority_update {
                http3::h3_sched_update_priority(
                    sched, h3_sched_key(slot_idx, cres.priority_stream_id as i64), cres.priority);
            }
            if st.header.kind == http3_wire::FRAME_SETTINGS {
                got_settings = true;
            }
        }
        if st.consumed == 0 {
            break;
        }
    }
    return got_settings;
}

fn h3_resolve_peer_uni_type(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    stream_id: i64,
    data: const u8[:],
    out: H3UniTypeResult&,
) -> bool {
    for i in table.slots[slot_idx].peer_uni_ids.len {
        if table.slots[slot_idx].peer_uni_ids[i] == stream_id {
            out.stype = table.slots[slot_idx].peer_uni_types[i];
            out.off = 0;
            return true;
        }
    }
    if data.len == 0 {
        return false;
    }
    let v = http3_wire::decode_varint(data);
    if v.status != http3_wire::VarintStatus.Ok {
        h3_close_with_err(table, slot_idx, target, http3_wire::H3_FRAME_ERROR);
        return false;
    }
    let stype = v.value;
    let pos = v.consumed;
    let res = http3_wire::control_register_unidi_stream(
        table.slots[slot_idx].control, stream_id as u64, stype);
    if !res.ok {
        h3_close_with_err(table, slot_idx, target, res.error_code);
        return false;
    }
    if table.slots[slot_idx].peer_uni_ids.len < 16 {
        table.slots[slot_idx].peer_uni_ids.push(stream_id);
        table.slots[slot_idx].peer_uni_types.push(stype);
    }
    out.stype = stype;
    out.off = pos;
    return true;
}

fn h3_feed_qpack_enc_stream(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    event: H3StreamEvent,
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
) {
    let prov = target.provider;
    let ufd = target.udp_fd;
    var pkt_buf: u8[2048] = [0; 2048];
    let conn_id = table.slots[slot_idx].conn_id;
    var dec_instr: u8[>..] = [];
    let status = http3_qpack::qpack_decoder_feed_encoder_stream(qdec, qdec_t, event.data, dec_instr);
    let ct = H3DispatchTarget {
        provider: prov,
        udp_fd: ufd,
        peer: table.slots[slot_idx].peer,
        local: table.slots[slot_idx].local,
        out_pkt: pkt_buf,
    };
    if status != http3_qpack::QpackStatus.Ok {
        h3_close_with_err(table, slot_idx, ct, http3_qpack::QPACK_ENCODER_STREAM_ERROR);
        return;
    }
    if dec_instr.len > 0 {
        h3_flush_uni_stream(ct, conn_id, table.slots[slot_idx].qpack_dec_stream_id, dec_instr);
    }
    let _ = silly_quic_provider::provider_extend_stream_credit(
        prov, conn_id, event.stream_id, event.data.len, event.data.len);
    h3_try_unblock_qpack_streams(table, slot_idx, ct, qdec, qdec_t);
}

fn h3_feed_qpack_dec_stream(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    event: H3StreamEvent,
    qenc: http3_qpack::QpackEncoder&,
    qenc_t: http3_qpack::QpackDynamicTable&,
) {
    let prov = target.provider;
    let ufd = target.udp_fd;
    let status = http3_qpack::qpack_encoder_feed_decoder_stream(qenc, qenc_t, event.data);
    if status != http3_qpack::QpackStatus.Ok {
        var pkt_buf: u8[2048] = [0; 2048];
        let ct = H3DispatchTarget {
            provider: prov,
            udp_fd: ufd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        h3_close_with_err(table, slot_idx, ct, http3_qpack::QPACK_DECODER_STREAM_ERROR);
        return;
    }
    let _ = silly_quic_provider::provider_extend_stream_credit(
        prov, table.slots[slot_idx].conn_id, event.stream_id, event.data.len, event.data.len);
}

fn h3_prepare_unidi_event(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    event: H3StreamEvent,
    resolved: H3UniTypeResult&,
) -> bool {
    var pkt_buf: u8[2048] = [0; 2048];
    let ct0 = H3DispatchTarget {
        provider: target.provider,
        udp_fd: target.udp_fd,
        peer: table.slots[slot_idx].peer,
        local: table.slots[slot_idx].local,
        out_pkt: pkt_buf,
    };
    if !h3_resolve_peer_uni_type(table, slot_idx, ct0, event.stream_id, event.data, resolved) {
        return false;
    }
    let stype = resolved.stype;
    let is_close = event.ev_type == silly_quic::QUIC_EV_STREAM_FIN
        || event.ev_type == silly_quic::QUIC_EV_STREAM_RESET
        || event.ev_type == silly_quic::QUIC_EV_STOP_SENDING;
    if is_close && (stype == 0x00 || stype == 0x02 || stype == 0x03) {
        h3_close_with_err(table, slot_idx, ct0, http3_wire::H3_CLOSED_CRITICAL_STREAM);
        return false;
    }
    return event.data.len > resolved.off;
}

fn quic_recv_one_pkt(
    cfg: QuicLoopConfig,
    ring: http3::Http3RetryKeyRing&,
    state: QuicRecvState&,
    target: H3DispatchTarget,
    peer: u8[:],
    local: u8[:],
) -> bool {
    var pkt: u8[2048] = [0; 2048];
    let n = silly_quic::udp_recv(cfg.udp_fd, pkt, peer, local);
    if n <= 0 {
        return false;
    }
    let init_budget = QuicInitialBudget {
        idle_timeout_ms: cfg.idle_timeout_ms,
        max_conns: state.quota,
        draining: state.draining,
    };
    var cid = silly_quic_provider::provider_recv_existing(
        state.provider, pkt[..n], peer, local);
    if cid == silly_quic::QUIC_RECV_NEW_INITIAL {
        cid = quic_handle_new_initial(target, cfg.policy, ring, pkt[..n], init_budget);
    }
    if cid > 0 {
        state.last_conn_id = cid;
        h3_flush_conn_pkts(target, cid);
    }
    return true;
}

fn quic_open_conn_slot(
    conn_table: H3ConnTable&,
    state: QuicRecvState&,
    target: H3DispatchTarget,
) -> i64 {
    let io = H3IoTarget {
        provider: state.provider,
        udp_fd: target.udp_fd,
        conn_id: state.last_conn_id,
    };
    return h3_conn_table_open(
        conn_table, io, state.h3_cfg, silly_transport::monotonic_ms().count, target.out_pkt);
}

fn quic_handle_ev_close_or_slot(
    conn_table: H3ConnTable&,
    ev: i64,
    conn_id: i64,
    now_ms: i64,
) -> i64 {
    let slot_idx = h3_conn_table_find(conn_table, conn_id);
    if slot_idx < 0 {
        return -1;
    }
    if ev == silly_quic::QUIC_EV_CONN_CLOSE {
        h3_conn_table_close(conn_table, slot_idx);
        return -1;
    }
    conn_table.slots[slot_idx].last_activity_ms = now_ms;
    return slot_idx;
}
