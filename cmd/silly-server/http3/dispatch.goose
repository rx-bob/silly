namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import access_log.h3_access;
import http3.conns;
import http3.qpack_runtime;
import http3.resumption_runtime;
import quic.provider;
import silly.src.http3.qpack.codec;
import silly.src.http3.qpack.decoder;
import silly.src.http3.session.admission;
import silly.src.http3.session.connection;
import silly.src.http3.session.drain;
import silly.src.http3.session.executor;
import silly.src.http3.session.options;
import silly.src.http3.session.streams;
import silly.src.http3.wire.control;
import silly.src.http3.wire.frames;

struct H3IoTarget {
    provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64,
    conn_id: i64,
}

struct H3DispatchTarget {
    provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64,
    peer: const u8[:],
    local: const u8[:],
    out_pkt: u8[:],
}

fn h3_flush_conn_pkts(target: H3DispatchTarget, conn_id: i64) {
    var out_path: u8[40] = [0; 40];
    var written = silly_quic_provider::provider_write_pkt_path(
        target.provider, conn_id, target.out_pkt, out_path);
    while written > 0 {
        let _ = silly_quic::udp_send(
            target.udp_fd, target.out_pkt[..written], out_path[0..20], out_path[20..40]);
        written = silly_quic_provider::provider_write_pkt_path(
            target.provider, conn_id, target.out_pkt, out_path);
    }
}

fn h3_close_with_err(table: H3ConnTable&, slot_idx: i64, target: H3DispatchTarget, err_code: u64) {
    if slot_idx < 0 || slot_idx >= table.slots.len || !table.slots[slot_idx].active {
        return;
    }
    let conn_id = table.slots[slot_idx].conn_id;
    let conn_target = H3DispatchTarget {
        provider: target.provider,
        udp_fd: target.udp_fd,
        peer: table.slots[slot_idx].peer,
        local: table.slots[slot_idx].local,
        out_pkt: target.out_pkt,
    };
    let n = silly_quic_provider::provider_close_conn(
        target.provider, conn_id, err_code as i64, target.out_pkt);
    if n > 0 {
        let _ = silly_quic::udp_send(
            target.udp_fd, target.out_pkt[..n], conn_target.peer, conn_target.local);
    }
    h3_flush_conn_pkts(conn_target, conn_id);
    h3_conn_table_close(table, slot_idx);
}

fn h3_slot_acquire_permits(table: H3ConnTable&, slot_idx: i64,
    key: http3::H3StreamKey, streaming: bool) -> bool {
        let need_run = !table.stream_slots[key.slot].permit.running_permit;
        let need_stream = streaming && !table.stream_slots[key.slot].permit.streaming_permit;
        if need_run && table.slots[slot_idx].running_requests >= table.slots[slot_idx].limits.max_running_requests {
            table.stream_slots[key.slot].permit.pending = true;
            table.stream_slots[key.slot].permit.pending_streaming = streaming;
            return false;
        }
        if need_stream && table.slots[slot_idx].streaming_requests
            >= table.slots[slot_idx].limits.max_concurrent_streaming_requests {
                table.stream_slots[key.slot].permit.pending = true;
                table.stream_slots[key.slot].permit.pending_streaming = true;
                return false;
        }
        if need_run {
            table.stream_slots[key.slot].permit.running_permit = true;
            table.slots[slot_idx].running_requests = table.slots[slot_idx].running_requests + 1;
        }
        if need_stream {
            table.stream_slots[key.slot].permit.streaming_permit = true;
            table.slots[slot_idx].streaming_requests = table.slots[slot_idx].streaming_requests + 1;
        }
        table.stream_slots[key.slot].permit.pending = false;
        table.stream_slots[key.slot].permit.pending_streaming = false;
        return true;
    }

fn h3_slot_release_streaming_permit(table: H3ConnTable&, slot_idx: i64, key: http3::H3StreamKey) {
    if table.stream_slots[key.slot].permit.streaming_permit {
        table.stream_slots[key.slot].permit.streaming_permit = false;
        if table.slots[slot_idx].streaming_requests > 0 {
            table.slots[slot_idx].streaming_requests = table.slots[slot_idx].streaming_requests - 1;
        }
    }
}

fn h3_slot_release_permits(table: H3ConnTable&, slot_idx: i64, key: http3::H3StreamKey) {
    if table.stream_slots[key.slot].permit.running_permit {
        table.stream_slots[key.slot].permit.running_permit = false;
        if table.slots[slot_idx].running_requests > 0 {
            table.slots[slot_idx].running_requests = table.slots[slot_idx].running_requests - 1;
        }
    }
    if table.stream_slots[key.slot].permit.streaming_permit {
        table.stream_slots[key.slot].permit.streaming_permit = false;
        if table.slots[slot_idx].streaming_requests > 0 {
            table.slots[slot_idx].streaming_requests = table.slots[slot_idx].streaming_requests - 1;
        }
    }
    let retained = table.stream_slots[key.slot].permit.retained_bytes;
    if retained > 0 {
        let dec = min(retained, table.slots[slot_idx].conn_retained_bytes);
        table.slots[slot_idx].conn_retained_bytes = table.slots[slot_idx].conn_retained_bytes - dec;
        table.slots[slot_idx].conn_credit_owed = table.slots[slot_idx].conn_credit_owed + retained;
        table.stream_slots[key.slot].permit.retained_bytes = 0;
    }
    table.stream_slots[key.slot].permit.credit_owed = 0;
    table.stream_slots[key.slot].permit.closed = true;
}

fn h3_slot_take_credit_grant(table: H3ConnTable&, slot_idx: i64,
    key: http3::H3StreamKey) -> http3::H3CreditGrant {
        var grant = http3::H3CreditGrant {
        };
        let stream_thresh = max(1, table.slots[slot_idx].limits.input_window_size / 2);
        let conn_thresh = max(1, table.slots[slot_idx].limits.conn_window_size / 2);
        if !table.stream_slots[key.slot].permit.closed
            && table.stream_slots[key.slot].permit.credit_owed >= stream_thresh {
                let d = min(
                    table.stream_slots[key.slot].permit.credit_owed,
                    table.slots[slot_idx].limits.input_window_size);
                grant.stream_delta = d;
                table.stream_slots[key.slot].permit.credit_owed =
                    table.stream_slots[key.slot].permit.credit_owed - d;
        }
        let conn_owed = table.slots[slot_idx].conn_credit_owed;
        if conn_owed > 0 && (conn_owed >= conn_thresh || grant.stream_delta > 0) {
            let d = min(conn_owed, table.slots[slot_idx].limits.conn_window_size);
            grant.conn_delta = d;
            table.slots[slot_idx].conn_credit_owed = conn_owed - d;
        }
        return grant;
    }

fn h3_dispatch_pending(table: H3ConnTable&, slot_idx: i64, target: H3DispatchTarget) {
    for i in table.stream_slots.len {
        let st = table.stream_slots[i];
        if st.occupied && st.conn_slot == slot_idx && st.permit.pending {
            let key = http3::H3StreamKey {
                slot: i,
                slot_generation: st.generation,
            };
            if h3_slot_acquire_permits(table, slot_idx, key, st.permit.pending_streaming) {
                let grant = h3_slot_take_credit_grant(table, slot_idx, key);
                if grant.stream_delta > 0 || grant.conn_delta > 0 {
                    let _ = silly_quic_provider::provider_extend_stream_credit(
                        target.provider, table.slots[slot_idx].conn_id, st.stream_id,
                        grant.stream_delta, grant.conn_delta);
                }
            }
        }
    }
}

fn h3_handle_stream_reset(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    stream_id: i64,
    qdec: http3_qpack::QpackDecoder&,
    sched: http3::H3PriorityScheduler&,
) {
    let key = h3_conn_lookup_stream(table, slot_idx, stream_id);
    if key.slot < 0 {
        return;
    }
    h3_sched_clear_stream(table, sched, slot_idx, table.slots[slot_idx].conn_id, stream_id);
    var dec_instr: u8[>..] = [];
    http3_qpack::qpack_decoder_cancel_stream(qdec, stream_id, dec_instr);
    if dec_instr.len > 0 {
        h3_flush_uni_stream(target, table.slots[slot_idx].conn_id,
            table.slots[slot_idx].qpack_dec_stream_id, dec_instr);
    }
    h3_slot_release_permits(table, slot_idx, key);
    let conn_delta = table.slots[slot_idx].conn_credit_owed;
    if conn_delta > 0 {
        table.slots[slot_idx].conn_credit_owed = 0;
        let _ = silly_quic_provider::provider_extend_stream_credit(
            target.provider, table.slots[slot_idx].conn_id, -1, 0, conn_delta);
    }
    h3_access_emit_stream(table.access,
        H3AccessEmitConn {
            peer20: table.slots[slot_idx].peer[..],
            local20: table.slots[slot_idx].local[..]
        },
        H3AccessEmitStream {
            slot_idx: key.slot,
            stream_id: stream_id,
            req_path: table.stream_slots[key.slot].req_path[..],
            status: 0,
            err: "reset",
        });
    h3_conn_close_stream(table, key);
    h3_dispatch_pending(table, slot_idx, target);
    h3_clear_blocked_headers(table, key.slot);
}

struct H3BidiFrame {
    frame_type: u64,
    payload: u8[:],
}

fn h3_apply_bidi_frame(table: H3ConnTable&, loc: H3StreamLoc, target: H3DispatchTarget,
    frame: H3BidiFrame, qdec: http3_qpack::QpackDecoder&, qdec_t: http3_qpack::QpackDynamicTable&) -> u64 {
        let slot_idx = loc.slot_idx;
        let key = loc.key;
        let frame_type = frame.frame_type;
        let payload = frame.payload;
        if frame_type == http3_wire::FRAME_HEADERS {
            let max_size = table.slots[slot_idx].field_section_max as i64;
            if payload.len > max_size {
                return http3::H3_ERR_EXCESSIVE_LOAD;
            }
            var qpack_out = http3_qpack::qpack_field_section_init(max_size);
            var dec_instr: u8[>..] = [];
            let status = http3_qpack::qpack_decoder_decode_section(qdec, qdec_t,
                table.stream_slots[key.slot].stream_id, payload, qpack_out, dec_instr);
            if status == http3_qpack::QpackStatus.Blocked {
                table.stream_slots[key.slot].qpack_blocked = true;
                h3_access_mark_qpack_blocked(table.access, key.slot);
                table.stream_slots[key.slot].qpack_ric = qdec.last_ric;
                table.stream_slots[key.slot].blocked_headers_off = table.blocked_headers_buf.len;
                table.stream_slots[key.slot].blocked_headers_len = payload.len;
                for b in payload {
                    table.blocked_headers_buf.push(b);
                }
                return 0;
            }
            if status != http3_qpack::QpackStatus.Ok {
                return http3::H3_ERR_QPACK_DECOMPRESSION_FAILED;
            }
            h3_extract_request_fields(table, key, qpack_out);
            h3_access_on_req_headers(table.access, key.slot, payload.len, qpack_out,
                table.stream_slots[key.slot].req_priority, silly_transport::monotonic_ms().count * 1000);
            h3_classify_0rtt_request(table, key);
            if dec_instr.len > 0 {
                h3_flush_uni_stream(
                    target, table.slots[slot_idx].conn_id,
                    table.slots[slot_idx].qpack_dec_stream_id, dec_instr);
            }
            table.stream_slots[key.slot].headers_received = true;
            return 0;
        }
        if frame_type == http3_wire::FRAME_DATA {
            if !table.stream_slots[key.slot].headers_received
                && !table.stream_slots[key.slot].qpack_blocked {
                    return http3::H3_ERR_FRAME_UNEXPECTED;
            }
            let max_body = table.slots[slot_idx].body_bytes_max;
            if table.stream_slots[key.slot].body_len + payload.len > max_body {
                return http3::H3_ERR_EXCESSIVE_LOAD;
            }
            table.stream_slots[key.slot].body_len = table.stream_slots[key.slot].body_len + payload.len;
            return 0;
        }
        if !http3_wire::is_grease_id(frame_type) {
            return http3::H3_ERR_FRAME_UNEXPECTED;
        }
        return 0;
    }

fn h3_consume_and_grant_bidi(table: H3ConnTable&, slot_idx: i64, key: http3::H3StreamKey,
    target: H3DispatchTarget, stream_id: i64, bytes: i64) {
        let dec = min(bytes, table.stream_slots[key.slot].permit.retained_bytes);
        table.stream_slots[key.slot].permit.retained_bytes =
            table.stream_slots[key.slot].permit.retained_bytes - dec;
        table.stream_slots[key.slot].permit.credit_owed =
            table.stream_slots[key.slot].permit.credit_owed + dec;
        let cdec = min(dec, table.slots[slot_idx].conn_retained_bytes);
        table.slots[slot_idx].conn_retained_bytes =
            table.slots[slot_idx].conn_retained_bytes - cdec;
        table.slots[slot_idx].conn_credit_owed =
            table.slots[slot_idx].conn_credit_owed + cdec;
        let grant = h3_slot_take_credit_grant(table, slot_idx, key);
        if grant.stream_delta > 0 || grant.conn_delta > 0 {
            let _ = silly_quic_provider::provider_extend_stream_credit(
                target.provider, table.slots[slot_idx].conn_id, stream_id,
                grant.stream_delta, grant.conn_delta);
        }
    }

fn h3_process_bidi_data(
    table: H3ConnTable&,
    loc: H3StreamLoc,
    target: H3DispatchTarget,
    data: const u8[:],
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
) -> bool {
    let slot_idx = loc.slot_idx;
    let key = loc.key;
    let stream_id = table.stream_slots[key.slot].stream_id;
    var off: i64 = 0;
    while off < data.len && table.slots[slot_idx].active {
        let st = http3_wire::frame_decoder_step(table.stream_slots[key.slot].dec, data[off..]);
        off = off + st.consumed;
        if st.status == http3_wire::FrameDecodeStatus.FrameTooLarge
            || st.status == http3_wire::FrameDecodeStatus.InvalidState {
                h3_close_with_err(table, slot_idx, target, http3_wire::H3_FRAME_ERROR);
                return false;
        }
        if st.status == http3_wire::FrameDecodeStatus.Frame {
            let fr = H3BidiFrame {
                frame_type: st.header.kind,
                payload: st.payload,
            };
            let err = h3_apply_bidi_frame(table, loc, target, fr, qdec, qdec_t);
            h3_access_add_req_stream_bytes(table.access, key.slot, fr.payload.len);
            if err != 0 {
                h3_close_with_err(table, slot_idx, target, err);
                return false;
            }
        }
        if st.consumed == 0 {
            break;
        }
    }
    if data.len > 0 && table.slots[slot_idx].active {
        h3_consume_and_grant_bidi(table, slot_idx, key, target, stream_id, data.len);
    }
    return table.slots[slot_idx].active;
}

fn h3_replay_pending_bidi(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
) {
    var pkt_buf: u8[2048] = [0; 2048];
    for i in table.stream_slots.len {
        let st = table.stream_slots[i];
        if !st.occupied || st.conn_slot != slot_idx || !st.permit.pending {
            continue;
        }
        let key = http3::H3StreamKey {
            slot: i,
            slot_generation: st.generation
        };
        if !h3_slot_acquire_permits(table, slot_idx, key, st.permit.pending_streaming) {
            continue;
        }
        let ct = H3DispatchTarget {
            provider: target.provider,
            udp_fd: target.udp_fd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        let loc = H3StreamLoc {
            slot_idx: slot_idx,
            key: key,
        };
        if st.pending_data.len > 0 {
            table.stream_slots[i].pending_data.clear();
            if !h3_process_bidi_data(table, loc, ct, st.pending_data[..], qdec, qdec_t) {
                return;
            }
        }
        if table.stream_slots[i].fin_received && !table.stream_slots[i].qpack_blocked {
            table.stream_slots[i].ready_to_stage = true;
        }
    }
}

fn h3_buffer_pending_data(table: H3ConnTable&, key: http3::H3StreamKey, event: H3StreamEvent) {
    for b in event.data {
        if table.stream_slots[key.slot].pending_data.len < 4096 {
            table.stream_slots[key.slot].pending_data.push(b);
        }
    }
    if event.ev_type == silly_quic::QUIC_EV_STREAM_FIN {
        table.stream_slots[key.slot].fin_received = true;
    }
}

fn h3_dispatch_bidi_stream(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    event: H3StreamEvent,
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
) {
    let stream_id = event.stream_id;
    var key = h3_conn_lookup_stream(table, slot_idx, stream_id);
    if key.slot < 0 {
        if http3::h3_drain_should_reject(table.slots[slot_idx].drain, stream_id) {
            let _ = silly_quic_provider::provider_shutdown_stream(
                target.provider, table.slots[slot_idx].conn_id, stream_id,
                http3::H3_ERR_REQUEST_REJECTED as i64);
            return;
        }
        key = h3_conn_open_stream(table, slot_idx, stream_id);
        if key.slot < 0 {
            return;
        }
        if stream_id > table.slots[slot_idx].conn.highest_bidi_id {
            table.slots[slot_idx].conn.highest_bidi_id = stream_id;
        }
    }
    if event.is_0rtt {
        table.stream_slots[key.slot].received_in_0rtt = true;
    }
    if event.data.len > 0 {
        table.stream_slots[key.slot].permit.retained_bytes += event.data.len;
        table.slots[slot_idx].conn_retained_bytes += event.data.len;
    }
    let is_fin = event.ev_type == silly_quic::QUIC_EV_STREAM_FIN;
    if !h3_slot_acquire_permits(table, slot_idx, key, !is_fin) {
        h3_buffer_pending_data(table, key, event);
        return;
    }
    if is_fin {
        table.stream_slots[key.slot].fin_received = true;
        h3_slot_release_streaming_permit(table, slot_idx, key);
    }
    let loc = H3StreamLoc {
        slot_idx: slot_idx,
        key: key,
    };
    if table.stream_slots[key.slot].pending_data.len > 0 {
        var pbuf: u8[..4096] = [];
        for b in table.stream_slots[key.slot].pending_data {
            pbuf.push(b);
        }
        table.stream_slots[key.slot].pending_data.clear();
        if !h3_process_bidi_data(table, loc, target, pbuf[..], qdec, qdec_t) {
            return;
        }
    }
    if event.data.len > 0 && !h3_process_bidi_data(table, loc, target, event.data, qdec, qdec_t) {
        return;
    }
    if table.stream_slots[key.slot].fin_received && table.slots[slot_idx].active
        && !table.stream_slots[key.slot].qpack_blocked {
            table.stream_slots[key.slot].ready_to_stage = true;
    }
    if is_fin && table.slots[slot_idx].active {
        h3_replay_pending_bidi(table, slot_idx, target, qdec, qdec_t);
    }
}

struct H3StreamEvent {
    ev_type: i64,
    stream_id: i64,
    data: const u8[:],
    now_ms: i64,
    is_0rtt: bool = false,
}

fn h3_dispatch_goaway(slot: H3ConnSlot&, target: H3DispatchTarget,
    now_ms: i64, graceful_timeout_ms: i64) {
        if !slot.active || slot.control_stream_id < 0 {
            return;
        }
        let cutoff = http3::h3_drain_begin_with_conn(slot.drain, slot.conn, now_ms, graceful_timeout_ms);
        var goaway_buf: u8[>..] = [];
        http3::h3_drain_encode_goaway(cutoff, goaway_buf);
        var out_path: u8[40] = [0; 40];
        let st = silly_quic::QuicStreamTarget {
            conn_id: slot.conn_id,
            stream_id: slot.control_stream_id,
            fin: false
        };
        let n = silly_quic_provider::provider_write_stream_path(
            target.provider, st, goaway_buf, target.out_pkt, out_path);
        if n > 0 {
            let _ = silly_quic::udp_send(target.udp_fd, target.out_pkt[..n], out_path[0..20], out_path[20..40]);
        }
        let conn_target = H3DispatchTarget {
            provider: target.provider,
            udp_fd: target.udp_fd,
            peer: slot.peer,
            local: slot.local,
            out_pkt: target.out_pkt,
        };
        h3_flush_conn_pkts(conn_target, slot.conn_id);
    }
