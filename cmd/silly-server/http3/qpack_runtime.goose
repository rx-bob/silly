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
        let n = silly_quic_provider::provider_write_stream(
            target.provider, conn_id, uni_stream_id, bytes, 0, target.out_pkt);
        if n > 0 {
            let _ = silly_quic::udp_send(
                target.udp_fd, target.out_pkt[..n], target.peer, target.local);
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

/// Re-decode any QPACK-blocked streams whose required insert count is now satisfied.
fn h3_try_unblock_qpack_streams(table: H3ConnTable&, slot_idx: i64,
    provider: silly_quic_provider::QuicEngineVtable, udp_fd: i64,
    qdec: http3_qpack::QpackDecoder&, qdec_t: http3_qpack::QpackDynamicTable&,
    qenc: http3_qpack::QpackEncoder&, qenc_t: http3_qpack::QpackDynamicTable&,
    sched_rt: H3SchedRuntime&, sched: http3::H3PriorityScheduler&, docroot_fd: i64, docroot_path: const u8[:]) {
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
            qdec, qdec_t, st.stream_id, hdr_slice, max_size, qpack_out, dec_instr);
        if status == http3_qpack::QpackStatus.Blocked {
            continue;
        }
        if status != http3_qpack::QpackStatus.Ok {
            let ct = H3DispatchTarget {
                provider: provider,
                udp_fd: udp_fd,
                peer: table.slots[slot_idx].peer,
                local: table.slots[slot_idx].local,
                out_pkt: pkt_buf,
            };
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
        let ct = H3DispatchTarget {
            provider: provider,
            udp_fd: udp_fd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        if dec_instr.len > 0 {
            h3_flush_uni_stream(ct, conn_id, table.slots[slot_idx].qpack_dec_stream_id, dec_instr);
        }
        if table.stream_slots[i].fin_received && table.slots[slot_idx].active {
            h3_stage_response(
                sched_rt, sched, table, slot_idx, key, provider, udp_fd, st.stream_id,
                docroot_fd, docroot_path, "", qenc, qenc_t, http3_wire::H3Priority {
                });
        }
    }
}

/// Process decoded control stream frames on slot_idx.
fn h3_process_control_chunk(table: H3ConnTable&, slot_idx: i64,
    provider: silly_quic_provider::QuicEngineVtable, udp_fd: i64,
    chunk: const u8[:],
    qenc: http3_qpack::QpackEncoder&, qenc_t: http3_qpack::QpackDynamicTable&,
    sched: http3::H3PriorityScheduler&) {
        var pkt_buf: u8[2048] = [0; 2048];
        let ct = H3DispatchTarget {
            provider: provider,
            udp_fd: udp_fd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        var off: i64 = 0;
        while off < chunk.len && table.slots[slot_idx].active {
            let st = http3_wire::frame_decoder_step(
                table.slots[slot_idx].control_dec, chunk[off..]);
            off = off + st.consumed;
            if st.status == http3_wire::FrameDecodeStatus.FrameTooLarge
                || st.status == http3_wire::FrameDecodeStatus.InvalidState {
                    h3_close_with_err(table, slot_idx, ct, http3_wire::H3_FRAME_ERROR);
                    return;
            }
            if st.status == http3_wire::FrameDecodeStatus.Frame {
                let cres = http3_wire::control_on_frame(
                    table.slots[slot_idx].control, st.header.kind, st.payload);
                if !cres.ok {
                    h3_close_with_err(table, slot_idx, ct, cres.error_code);
                    return;
                }
                if cres.has_priority_update {
                    http3::h3_sched_update_priority(
                        sched, cres.priority_stream_id as i64, cres.priority);
                }
                if st.header.kind == http3_wire::FRAME_SETTINGS {
                    let p_cap = table.slots[slot_idx].control.peer_settings.qpack_max_table_capacity as i64;
                    let p_blk = table.slots[slot_idx].control.peer_settings.qpack_blocked_streams as i64;
                    var enc_instr: u8[>..] = [];
                    http3_qpack::qpack_encoder_apply_peer_settings(qenc, qenc_t, p_cap, p_blk, enc_instr);
                    if enc_instr.len > 0 {
                        h3_flush_uni_stream(
                            ct, table.slots[slot_idx].conn_id,
                            table.slots[slot_idx].qpack_enc_stream_id, enc_instr);
                    }
                }
            }
            if st.consumed == 0 {
                break;
            }
        }
    }

/// Lookup or register a peer unidirectional stream type without re-parsing on continuations.
fn h3_resolve_peer_uni_type(table: H3ConnTable&, slot_idx: i64, target: H3DispatchTarget,
    stream_id: i64, data: const u8[:], out_type: u64&, out_off: i64&) -> bool {
        for i in table.slots[slot_idx].peer_uni_ids.len {
            if table.slots[slot_idx].peer_uni_ids[i] == stream_id {
                out_type = table.slots[slot_idx].peer_uni_types[i];
                out_off = 0;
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
        out_type = stype;
        out_off = pos;
        return true;
    }

/// Feed a QPACK encoder stream chunk, flush decoder instructions, and unblock streams.
fn h3_feed_qpack_enc_stream(table: H3ConnTable&, slot_idx: i64,
    provider: silly_quic_provider::QuicEngineVtable, udp_fd: i64,
    stream_id: i64, chunk: const u8[:],
    qdec: http3_qpack::QpackDecoder&, qdec_t: http3_qpack::QpackDynamicTable&,
    qenc: http3_qpack::QpackEncoder&, qenc_t: http3_qpack::QpackDynamicTable&,
    sched_rt: H3SchedRuntime&, sched: http3::H3PriorityScheduler&, docroot_fd: i64, docroot_path: const u8[:]) {
        var pkt_buf: u8[2048] = [0; 2048];
        let conn_id = table.slots[slot_idx].conn_id;
        var dec_instr: u8[>..] = [];
        let status = http3_qpack::qpack_decoder_feed_encoder_stream(qdec, qdec_t, chunk, dec_instr);
        let ct = H3DispatchTarget {
            provider: provider,
            udp_fd: udp_fd,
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
            provider, conn_id, stream_id, chunk.len, chunk.len);
        h3_try_unblock_qpack_streams(
            table, slot_idx, provider, udp_fd, qdec, qdec_t,
            qenc, qenc_t, sched_rt, sched, docroot_fd, docroot_path);
    }

/// Dispatch incoming unidirectional stream events (control, QPACK encoder, QPACK decoder).
fn h3_dispatch_unidi_event(table: H3ConnTable&, slot_idx: i64,
    provider: silly_quic_provider::QuicEngineVtable, udp_fd: i64,
    ev_type: i64, stream_id: i64, data: const u8[:],
    qdec: http3_qpack::QpackDecoder&, qdec_t: http3_qpack::QpackDynamicTable&,
    qenc: http3_qpack::QpackEncoder&, qenc_t: http3_qpack::QpackDynamicTable&,
    sched_rt: H3SchedRuntime&, sched: http3::H3PriorityScheduler&, docroot_fd: i64, docroot_path: const u8[:]) {
        var stype: u64 = 0;
        var off: i64 = 0;
        var pkt_buf: u8[2048] = [0; 2048];
        let ct0 = H3DispatchTarget {
            provider: provider,
            udp_fd: udp_fd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        if !h3_resolve_peer_uni_type(table, slot_idx, ct0, stream_id, data, stype, off) {
            return;
        }
        let is_close = ev_type == silly_quic::QUIC_EV_STREAM_FIN
            || ev_type == silly_quic::QUIC_EV_STREAM_RESET
            || ev_type == silly_quic::QUIC_EV_STOP_SENDING;
        if is_close && (stype == 0x00 || stype == 0x02 || stype == 0x03) {
            h3_close_with_err(table, slot_idx, ct0, http3_wire::H3_CLOSED_CRITICAL_STREAM);
            return;
        }
        let chunk = data[off..];
        if chunk.len == 0 {
            return;
        }
        let conn_id = table.slots[slot_idx].conn_id;
        if stype == 0x00 {
            h3_process_control_chunk(table, slot_idx, provider, udp_fd, chunk, qenc, qenc_t, sched);
        } else if stype == 0x02 {
            h3_feed_qpack_enc_stream(
                table, slot_idx, provider, udp_fd, stream_id, chunk, qdec, qdec_t,
                qenc, qenc_t, sched_rt, sched, docroot_fd, docroot_path);
        } else if stype == 0x03 {
            let status = http3_qpack::qpack_encoder_feed_decoder_stream(qenc, qenc_t, chunk);
            if status != http3_qpack::QpackStatus.Ok {
                let ct = H3DispatchTarget {
                    provider: provider,
                    udp_fd: udp_fd,
                    peer: table.slots[slot_idx].peer,
                    local: table.slots[slot_idx].local,
                    out_pkt: pkt_buf,
                };
                h3_close_with_err(table, slot_idx, ct, http3_qpack::QPACK_DECODER_STREAM_ERROR);
                return;
            }
            let _ = silly_quic_provider::provider_extend_stream_credit(
                provider, conn_id, stream_id, chunk.len, chunk.len);
        }
    }
