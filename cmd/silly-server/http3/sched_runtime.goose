namespace standalone;

import access_log.h3_access;

let H3_MAX_BODY_BYTES: i64 = 65536;
let H3_DEFAULT_BODY_BYTES: i64 = 1024;
let H3_PUMP_MAX_PKTS: i64 = 16;
let H3_SCHED_QUANTUM: i64 = 4096;

struct H3StageReq {
    slot_idx: i64,
    key: http3::H3StreamKey,
    stream_id: i64,
    header_pri: http3_wire::H3Priority,
}

fn h3_path_has_dotdot(path: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < path.len {
        if path[i] == '.' && i + 1 < path.len && path[i + 1] == '.' {
            let prev_ok = i == 0 || path[i - 1] == '/';
            let next_ok = i + 2 == path.len || path[i + 2] == '/';
            if prev_ok && next_ok {
                return true;
            }
        }
        i = i + 1;
    }
    return false;
}

fn h3_find_response_buf(table: H3ConnTable&, conn_id: i64, stream_id: i64) -> i64 {
    for i in table.resp_bufs.len {
        let b = table.resp_bufs[i];
        if b.active && b.conn_id == conn_id && b.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn h3_alloc_response_buf(table: H3ConnTable&) -> i64 {
    for i in table.resp_bufs.len {
        if !table.resp_bufs[i].active {
            return i;
        }
    }
    table.resp_bufs.push(H3ResponseBuf {
    });
    return table.resp_bufs.len - 1;
}

fn h3_append_frame(buf: H3ResponseBuf&, kind: u64, payload: const u8[:]) {
    let kbytes = http3_wire::encode_varint_bytes(kind);
    let lbytes = http3_wire::encode_varint_bytes(payload.len as u64);
    for i in kbytes.len {
        if buf.len < buf.data.len {
            buf.data[buf.len] = kbytes[i];
            buf.len = buf.len + 1;
        }
    }
    for i in lbytes.len {
        if buf.len < buf.data.len {
            buf.data[buf.len] = lbytes[i];
            buf.len = buf.len + 1;
        }
    }
    for i in payload.len {
        if buf.len < buf.data.len {
            buf.data[buf.len] = payload[i];
            buf.len = buf.len + 1;
        }
    }
}

fn h3_qpack_add_field(sec: http3_qpack::QpackFieldSection&, name: const u8[:], value: const u8[:]) {
    let noff = sec.buf.len;
    for i in name.len {
        sec.buf.push(name[i]);
    }
    let voff = sec.buf.len;
    for i in value.len {
        sec.buf.push(value[i]);
    }
    sec.fields.push(http3_qpack::QpackFieldSpan {
        name_off: noff,
        name_len: name.len,
        value_off: voff,
        value_len: value.len,
    });
}

fn h3_format_i64(val: i64, out: u8[>..]&) {
    if val == 0 {
        out.push('0');
        return;
    }
    var tmp: u8[>..] = [];
    var n = val;
    while n > 0 {
        tmp.push(('0' + (n % 10)) as u8);
        n = n / 10;
    }
    var i = tmp.len - 1;
    while i >= 0 {
        out.push(tmp[i]);
        i = i - 1;
    }
}

fn h3_read_docroot_file(
    is_head: bool,
    docroot_path: const u8[:],
    req_path: const u8[:],
    body_buf: u8[>..]&,
) -> bool {
    if !is_head && docroot_path.len > 0 && req_path.len > 1 && req_path[0] == '/' && !h3_path_has_dotdot(req_path) {
        var full_path: u8[>..] = [];
        for i in docroot_path.len {
            full_path.push(docroot_path[i]);
        }
        for i in req_path.len {
            full_path.push(req_path[i]);
        }
        let count = read_file(full_path, 0, H3_MAX_BODY_BYTES, body_buf);
        if count >= 0 {
            return true;
        }
    }
    return false;
}

fn h3_sched_key(slot_idx: i64, stream_id: i64) -> i64 {
    return (slot_idx << 40) | stream_id;
}

fn h3_sched_key_slot(sched_key: i64) -> i64 {
    return sched_key >> 40;
}

fn h3_sched_key_stream(sched_key: i64) -> i64 {
    return sched_key & 0xffffffffff;
}

fn h3_fill_response_buf(
    table: H3ConnTable&,
    req: H3StageReq,
    qpack_section: const u8[:],
    body_buf: const u8[:],
    has_file_body: bool,
    is_head: bool,
) {
    let idx = h3_alloc_response_buf(table);
    table.resp_bufs[idx].active = true;
    table.resp_bufs[idx].conn_id = table.slots[req.slot_idx].conn_id;
    table.resp_bufs[idx].stream_id = req.stream_id;
    table.resp_bufs[idx].key = req.key;
    table.resp_bufs[idx].offset = 0;
    table.resp_bufs[idx].len = 0;
    h3_append_frame(table.resp_bufs[idx], http3_wire::FRAME_HEADERS, qpack_section);
    if !is_head {
        if has_file_body {
            h3_append_frame(table.resp_bufs[idx], http3_wire::FRAME_DATA, body_buf);
        } else {
            var body: u8[1024] = ['x'; 1024];
            h3_append_frame(table.resp_bufs[idx], http3_wire::FRAME_DATA, body[..]);
        }
    }
}

fn h3_stage_response(
    table: H3ConnTable&,
    target: H3DispatchTarget,
    req: H3StageReq,
    sched: http3::H3PriorityScheduler&,
    qenc: http3_qpack::QpackEncoder&,
    qenc_t: http3_qpack::QpackDynamicTable&,
) {
    let prov = target.provider;
    let ufd = target.udp_fd;
    let conn_id = table.slots[req.slot_idx].conn_id;
    let is_425 = table.stream_slots[req.key.slot].early_rejected_425;
    let is_head = table.stream_slots[req.key.slot].is_head || is_425;
    var pbuf: u8[256] = [0; 256];
    let plen = min(table.stream_slots[req.key.slot].req_path.len, 256);
    for pi in plen {
        pbuf[pi] = table.stream_slots[req.key.slot].req_path[pi];
    }
    var body_buf: u8[>..] = [];
    let has_file_body = !is_425 && h3_read_docroot_file(is_head, table.docroot_path[..], pbuf[0..plen], body_buf);
    let body_len: i64 = if is_head {
        0
    } else if has_file_body {
        body_buf.len
    } else {
        H3_DEFAULT_BODY_BYTES
    };
    var hdrs = http3_qpack::qpack_field_section_init(16384);
    h3_qpack_add_field(hdrs, "server", "silly");
    h3_qpack_add_field(hdrs, "content-type", "application/octet-stream");
    var cl_buf: u8[>..] = [];
    h3_format_i64(body_len, cl_buf);
    h3_qpack_add_field(hdrs, "content-length", cl_buf[..]);
    var enc_instr: u8[>..] = [];
    var qpack_section: u8[>..] = [];
    let meta = http3_qpack::QpackResponseMeta {
        stream_id: req.stream_id,
        status: if is_425 {
            425
        } else {
            200
        },
    };
    let _ = http3_qpack::qpack_encoder_encode_response(
        qenc, qenc_t, meta, hdrs, enc_instr, qpack_section);
    if enc_instr.len > 0 {
        var pkt_buf: u8[2048] = [0; 2048];
        let ct = H3DispatchTarget {
            provider: prov,
            udp_fd: ufd,
            peer: table.slots[req.slot_idx].peer,
            local: table.slots[req.slot_idx].local,
            out_pkt: pkt_buf,
        };
        h3_flush_uni_stream(ct, conn_id, table.slots[req.slot_idx].qpack_enc_stream_id, enc_instr);
    }
    h3_fill_response_buf(table, req, qpack_section[..], body_buf[..], has_file_body, is_head);
    http3::h3_sched_enqueue(sched, h3_sched_key(req.slot_idx, req.stream_id), req.header_pri);
}

fn h3_sched_clear_stream(table: H3ConnTable&, sched: http3::H3PriorityScheduler&,
    slot_idx: i64, conn_id: i64, stream_id: i64) {
        http3::h3_sched_remove(sched, h3_sched_key(slot_idx, stream_id));
        let idx = h3_find_response_buf(table, conn_id, stream_id);
        if idx >= 0 {
            table.resp_bufs[idx].active = false;
            table.resp_bufs[idx].len = 0;
            table.resp_bufs[idx].offset = 0;
        }
    }

fn h3_finish_staged_stream(
    sched: http3::H3PriorityScheduler&,
    table: H3ConnTable&,
    slot_idx: i64,
    buf_idx: i64,
    sched_key: i64,
) {
    let key = table.resp_bufs[buf_idx].key;
    let status: i64 = if table.stream_slots[key.slot].early_rejected_425 {
        425
    } else {
        200
    };
    let now_us = silly_transport::monotonic_ms().count * 1000;
    h3_access_record_resp_head(table.access, key.slot, H3RespHeadTelemetry {
        status: status,
        body_len: table.resp_bufs[buf_idx].len,
        now_us: now_us,
    });
    h3_access_record_terminal(table.access, key.slot, now_us);
    var ci64: i64[16] = [0; 16];
    var ctxt: u8[256] = [0; 256];
    if table.access.enabled && table.access.provider_handle != 0 && table.slots[slot_idx].conn_id != 0 {
        let _ = silly_quic_provider::provider_conn_telemetry(silly_quic_provider::QuicEngineVtable {
            handle: table.access.provider_handle
        }, table.slots[slot_idx].conn_id, ci64[..], ctxt[..]);
    }
    h3_access_emit_stream(table.access,
        H3AccessEmitConn {
            conn_i64: ci64[..],
            conn_text: ctxt[..],
            peer20: table.slots[slot_idx].peer[..],
            local20: table.slots[slot_idx].local[..],
        },
        H3AccessEmitStream {
            slot_idx: key.slot,
            stream_id: table.stream_slots[key.slot].stream_id,
            req_path: table.stream_slots[key.slot].req_path[..],
            status: status,
            err: "",
        });
    h3_slot_release_permits(table, slot_idx, key);
    h3_conn_close_stream(table, key);
    http3::h3_sched_remove(sched, sched_key);
    table.resp_bufs[buf_idx].active = false;
    table.resp_bufs[buf_idx].len = 0;
    table.resp_bufs[buf_idx].offset = 0;
}

fn h3_sched_send_chunk(
    table: H3ConnTable&,
    target: H3DispatchTarget,
    slot_idx: i64,
    buf_idx: i64,
    out_meta: i64[:],
) -> i64 {
    let rem = table.resp_bufs[buf_idx].len - table.resp_bufs[buf_idx].offset;
    let end_off = table.resp_bufs[buf_idx].offset + min(rem, H3_SCHED_QUANTUM);
    let fin = if end_off == table.resp_bufs[buf_idx].len {
        1
    } else {
        0
    };
    out_meta[0] = fin;
    out_meta[1] = 0;
    var out_path: u8[40] = [0; 40];
    let st = silly_quic::QuicStreamTarget {
        conn_id: table.slots[slot_idx].conn_id,
        stream_id: table.resp_bufs[buf_idx].stream_id,
        fin: fin == 1,
    };
    let n = silly_quic_provider::provider_write_stream_chunk_path(
        target.provider, st,
        table.resp_bufs[buf_idx].data[table.resp_bufs[buf_idx].offset..end_off],
        target.out_pkt, out_meta, out_path);
    if n > 0 {
        h3_access_add_resp_stream_bytes(
            table.access, table.resp_bufs[buf_idx].key.slot, end_off - table.resp_bufs[buf_idx].offset);
        let _ = silly_quic::udp_send(
            target.udp_fd, target.out_pkt[..n], out_path[0..20], out_path[20..40]);
        h3_tick_key_update_on_send(
            target.provider, table.slots[slot_idx], table.key_update_policy);
    }
    return n;
}

fn h3_sched_pump(
    sched: http3::H3PriorityScheduler&,
    table: H3ConnTable&,
    target: H3DispatchTarget,
) -> bool {
    var pkts: i64 = 0;
    var out_meta: i64[2] = [0; 2];
    while pkts < H3_PUMP_MAX_PKTS {
        let sched_key = http3::h3_sched_pick_next(sched);
        if sched_key < 0 {
            break;
        }
        let slot_idx = h3_sched_key_slot(sched_key);
        let stream_id = h3_sched_key_stream(sched_key);
        if slot_idx < 0 || slot_idx >= table.slots.len || !table.slots[slot_idx].active {
            http3::h3_sched_remove(sched, sched_key);
            continue;
        }
        let conn_id = table.slots[slot_idx].conn_id;
        let buf_idx = h3_find_response_buf(table, conn_id, stream_id);
        if buf_idx < 0 {
            http3::h3_sched_remove(sched, sched_key);
            continue;
        }
        let rem = table.resp_bufs[buf_idx].len - table.resp_bufs[buf_idx].offset;
        if rem <= 0 {
            h3_finish_staged_stream(sched, table, slot_idx, buf_idx, sched_key);
            h3_dispatch_pending(table, slot_idx, target);
            continue;
        }
        let n = h3_sched_send_chunk(table, target, slot_idx, buf_idx, out_meta);
        let fin = if table.resp_bufs[buf_idx].offset + min(rem, H3_SCHED_QUANTUM) == table.resp_bufs[buf_idx].len {
            1
        } else {
            0
        };
        let datalen = out_meta[0];
        if datalen > 0 {
            table.resp_bufs[buf_idx].offset = table.resp_bufs[buf_idx].offset + datalen;
            let finished = table.resp_bufs[buf_idx].offset >= table.resp_bufs[buf_idx].len && fin == 1;
            http3::h3_sched_on_written(sched, sched_key, datalen, finished);
            if finished {
                h3_finish_staged_stream(sched, table, slot_idx, buf_idx, sched_key);
                h3_dispatch_pending(table, slot_idx, target);
            }
        }
        pkts = pkts + 1;
        if out_meta[1] == 1 {
            continue;
        }
        if n <= 0 || datalen <= 0 {
            return false;
        }
    }
    return sched.active_count > 0;
}

fn h3_stage_ready_streams(
    table: H3ConnTable&,
    slot_idx: i64,
    target: H3DispatchTarget,
    sched: http3::H3PriorityScheduler&,
    qenc: http3_qpack::QpackEncoder&,
    qenc_t: http3_qpack::QpackDynamicTable&,
) {
    let prov = target.provider;
    let ufd = target.udp_fd;
    var pkt_buf: u8[2048] = [0; 2048];
    for i in table.stream_slots.len {
        if !table.stream_slots[i].occupied || table.stream_slots[i].conn_slot != slot_idx {
            continue;
        }
        if !table.stream_slots[i].ready_to_stage {
            continue;
        }
        table.stream_slots[i].ready_to_stage = false;
        if !table.slots[slot_idx].active {
            return;
        }
        let key = http3::H3StreamKey {
            slot: i,
            slot_generation: table.stream_slots[i].generation,
        };
        let req = H3StageReq {
            slot_idx: slot_idx,
            key: key,
            stream_id: table.stream_slots[i].stream_id,
            header_pri: table.stream_slots[i].req_priority,
        };
        let ct = H3DispatchTarget {
            provider: prov,
            udp_fd: ufd,
            peer: table.slots[slot_idx].peer,
            local: table.slots[slot_idx].local,
            out_pkt: pkt_buf,
        };
        h3_stage_response(table, ct, req, sched, qenc, qenc_t);
    }
}
