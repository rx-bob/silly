namespace http3_qpack;

import .codec;
import .static_table;
import .table;

struct QpackEncoderStreamRef {
    stream_id: i64 = 0,
    min_abs: u64 = 0,
    ric: u64 = 0,
    refs: u64[16] = [0; 16],
    ref_len: i64 = 0,
    active: bool = false,
}

root struct QpackEncoder {
    local_max_capacity: i64 = 0,
    peer_max_capacity: i64 = 0,
    peer_max_blocked_streams: i64 = 0,
    effective_capacity: i64 = 0,
    capacity_sent: bool = false,
    known_received_count: u64 = 0,
    blocked_streams_used: i64 = 0,
    stream_refs: QpackEncoderStreamRef[>..] = [],
    dec_pending: u8[>..] = [],
}

fn enc_prefix_int(val: u64, prefix_bits: i64, mask: u8, out: u8[>..]&) {
    let max_prefix = ((1 as u64) << (prefix_bits as u64)) - 1;
    if val < max_prefix {
        out.push(mask | (val as u8));
        return;
    }
    out.push(mask | (max_prefix as u8));
    var rem = val - max_prefix;
    while rem >= 128 {
        out.push(((rem & 0x7f) | 0x80) as u8);
        rem = rem >> 7;
    }
    out.push(rem as u8);
}

fn enc_string_lit(s: u8[:], prefix_bits: i64, mask: u8, out: u8[>..]&) {
    enc_prefix_int(s.len as u64, prefix_bits, mask, out);
    for i in s.len {
        out.push(s[i]);
    }
}

fn qpack_encoder_init(enc: QpackEncoder&, table: QpackDynamicTable&, local_max_cap: i64) {
    var cap = local_max_cap;
    if cap < 0 {
        cap = 0;
    }
    enc.local_max_capacity = cap;
    enc.peer_max_capacity = 0;
    enc.peer_max_blocked_streams = 0;
    enc.effective_capacity = 0;
    enc.capacity_sent = false;
    enc.known_received_count = 0;
    enc.blocked_streams_used = 0;
    enc.stream_refs = [];
    enc.dec_pending = [];
    qpack_table_init(table, cap);
}

fn qpack_encoder_apply_peer_settings(
    enc: QpackEncoder&,
    table: QpackDynamicTable&,
    peer_max_cap: i64,
    peer_blocked_streams: i64,
    enc_instr_out: u8[>..]&
) {
    var pcap = peer_max_cap;
    if pcap < 0 {
        pcap = 0;
    }
    var pblk = peer_blocked_streams;
    if pblk < 0 {
        pblk = 0;
    }
    enc.peer_max_capacity = pcap;
    enc.peer_max_blocked_streams = pblk;
    var eff = enc.local_max_capacity;
    if pcap < eff {
        eff = pcap;
    }
    enc.effective_capacity = eff;
    if eff > 0 && !enc.capacity_sent {
        if qpack_table_set_capacity(table, eff, true) {
            enc_prefix_int(eff as u64, 5, 0x20, enc_instr_out);
            enc.capacity_sent = true;
        }
    }
}

fn find_static_exact(name: u8[:], value: u8[:]) -> i64 {
    for i in static_table_len() {
        var e = QpackStaticEntry {
            ..
        };
        if static_table_get(i, e) {
            if e.name == name && e.value == value {
                return i;
            }
        }
    }
    return -1;
}

fn find_static_name(name: u8[:]) -> i64 {
    for i in static_table_len() {
        var e = QpackStaticEntry {
            ..
        };
        if static_table_get(i, e) {
            if e.name == name {
                return i;
            }
        }
    }
    return -1;
}

fn find_dyn_exact(table: QpackDynamicTable&, name: u8[:], value: u8[:]) -> i64 {
    var i = table.entries.len - 1;
    while i >= 0 {
        let e = table.entries[i];
        if e.name_len == name.len && e.val_len == value.len {
            let en = table.bytes[e.name_off..e.name_off + e.name_len];
            let ev = table.bytes[e.val_off..e.val_off + e.val_len];
            if en == name && ev == value {
                return i;
            }
        }
        i -= 1;
    }
    return -1;
}

fn record_ref(
    table: QpackDynamicTable&,
    sref: QpackEncoderStreamRef&,
    entry_idx: i64,
    abs_idx: u64
) {
    for i in sref.ref_len {
        if sref.refs[i] == abs_idx {
            return;
        }
    }
    if sref.ref_len < 16 {
        sref.refs[sref.ref_len] = abs_idx;
        sref.ref_len += 1;
        table.entries[entry_idx].ref_count += 1;
    }
    if sref.ric == 0 || abs_idx < sref.min_abs {
        sref.min_abs = abs_idx;
    }
    if abs_idx + 1 > sref.ric {
        sref.ric = abs_idx + 1;
    }
}

fn can_reference_abs(enc: QpackEncoder&, abs_idx: u64, already_blocked: bool) -> bool {
    if abs_idx < enc.known_received_count {
        return true;
    }
    if already_blocked {
        return true;
    }
    return enc.blocked_streams_used < enc.peer_max_blocked_streams;
}

root struct QpackEncodeOut {
    base: u64 = 0,
    enc_instr: u8[>..] = [],
    lines: u8[>..] = [],
}

struct QpackResponseMeta {
    stream_id: i64 = 0,
    status: i64 = 200,
}

fn encode_one_header(
    enc: QpackEncoder&,
    table: QpackDynamicTable&,
    name: u8[:],
    value: u8[:],
    sref: QpackEncoderStreamRef&,
    out: QpackEncodeOut&,
) {
    let base = out.base;
    let st_exact = find_static_exact(name, value);
    if st_exact >= 0 {
        enc_prefix_int(st_exact as u64, 6, 0xc0, out.lines);
        return;
    }
    let already_blk = sref.ric > enc.known_received_count;
    let dyn_idx = find_dyn_exact(table, name, value);
    if dyn_idx >= 0 {
        let abs_idx = table.entries[dyn_idx].abs_index;
        if can_reference_abs(enc, abs_idx, already_blk) && sref.ref_len < 16 {
            record_ref(table, sref, dyn_idx, abs_idx);
            if abs_idx < base {
                enc_prefix_int(base - 1 - abs_idx, 6, 0x80, out.lines);
            } else {
                enc_prefix_int(abs_idx - base, 4, 0x10, out.lines);
            }
            return;
        }
    }
    let st_name = find_static_name(name);
    if enc.effective_capacity > 0 && sref.ref_len < 16 && can_reference_abs(enc, table.insert_count, already_blk) {
        if qpack_table_insert(table, name, value, true) {
            let new_idx = table.entries.len - 1;
            let abs_idx = table.entries[new_idx].abs_index;
            if st_name >= 0 {
                enc_prefix_int(st_name as u64, 6, 0xc0, out.enc_instr);
            } else {
                enc_string_lit(name, 5, 0x40, out.enc_instr);
            }
            enc_string_lit(value, 7, 0x00, out.enc_instr);
            record_ref(table, sref, new_idx, abs_idx);
            enc_prefix_int(abs_idx - base, 4, 0x10, out.lines);
            return;
        }
    }
    if st_name >= 0 {
        enc_prefix_int(st_name as u64, 4, 0x50, out.lines);
        enc_string_lit(value, 7, 0x00, out.lines);
    } else {
        enc_string_lit(name, 3, 0x20, out.lines);
        enc_string_lit(value, 7, 0x00, out.lines);
    }
}

fn encode_section_prefix(table: QpackDynamicTable&, ric: u64, base: u64, out: u8[>..]&) {
    var enc_ric: u64 = 0;
    if ric > 0 {
        let max_entries = (table.max_capacity / 32) as u64;
        enc_ric = (ric % (2 * max_entries)) + 1;
    }
    enc_prefix_int(enc_ric, 8, 0x00, out);
    if base >= ric {
        enc_prefix_int(base - ric, 7, 0x00, out);
    } else {
        enc_prefix_int(ric - base - 1, 7, 0x80, out);
    }
}

fn format_status_bytes(status: i64, out: u8[>..]&) {
    var v = status;
    if v < 100 || v > 599 {
        v = 200;
    }
    out.push((48 + (v / 100)) as u8);
    out.push((48 + ((v / 10) % 10)) as u8);
    out.push((48 + (v % 10)) as u8);
}

fn qpack_encoder_encode_response(
    enc: QpackEncoder&,
    table: QpackDynamicTable&,
    meta: QpackResponseMeta,
    headers: QpackFieldSection&,
    enc_instr_out: u8[>..]&,
    section_out: u8[>..]&
) -> QpackStatus {
    let base = table.insert_count;
    var sref = QpackEncoderStreamRef {
        stream_id: meta.stream_id,
        active: true,
        ..
    };
    var out = QpackEncodeOut {
        base: base,
        ..
    };
    var status_buf: u8[>..] = [];
    format_status_bytes(meta.status, status_buf);
    encode_one_header(enc, table, ":status", status_buf[0..status_buf.len], sref, out);

    for i in headers.fields.len {
        let f = headers.fields[i];
        let n = headers.buf[f.name_off..f.name_off + f.name_len];
        let v = headers.buf[f.value_off..f.value_off + f.value_len];
        encode_one_header(enc, table, n, v, sref, out);
    }

    for b in out.enc_instr {
        enc_instr_out.push(b);
    }
    encode_section_prefix(table, sref.ric, base, section_out);
    for b in out.lines {
        section_out.push(b);
    }
    if sref.ric > 0 {
        if sref.ric > enc.known_received_count {
            enc.blocked_streams_used += 1;
        }
        enc.stream_refs.push(sref);
    }
    return QpackStatus.Ok;
}

fn recompute_blocked_streams(enc: QpackEncoder&) {
    var count: i64 = 0;
    for i in enc.stream_refs.len {
        if enc.stream_refs[i].active && enc.stream_refs[i].ric > enc.known_received_count {
            count += 1;
        }
    }
    enc.blocked_streams_used = count;
}

fn release_stream_ref(enc: QpackEncoder&, table: QpackDynamicTable&, idx: i64) {
    for r in enc.stream_refs[idx].ref_len {
        let abs_idx = enc.stream_refs[idx].refs[r];
        if abs_idx >= table.dropped_count && abs_idx < table.insert_count {
            let tidx = (abs_idx - table.dropped_count) as i64;
            if tidx >= 0 && tidx < table.entries.len && table.entries[tidx].ref_count > 0 {
                table.entries[tidx].ref_count -= 1;
            }
        }
    }
    enc.stream_refs[idx].active = false;
    recompute_blocked_streams(enc);
}

fn handle_section_ack(enc: QpackEncoder&, table: QpackDynamicTable&, stream_id: i64) -> QpackStatus {
    for i in enc.stream_refs.len {
        if enc.stream_refs[i].active && enc.stream_refs[i].stream_id == stream_id {
            let ric = enc.stream_refs[i].ric;
            if ric > enc.known_received_count {
                enc.known_received_count = ric;
            }
            release_stream_ref(enc, table, i);
            return QpackStatus.Ok;
        }
    }
    return QpackStatus.DecoderStreamError;
}

fn handle_stream_cancel(enc: QpackEncoder&, table: QpackDynamicTable&, stream_id: i64) {
    for i in enc.stream_refs.len {
        if enc.stream_refs[i].active && enc.stream_refs[i].stream_id == stream_id {
            release_stream_ref(enc, table, i);
        }
    }
}

fn compact_dec_pending(enc: QpackEncoder&, consumed: i64) {
    if consumed <= 0 {
        return;
    }
    if consumed >= enc.dec_pending.len {
        enc.dec_pending = [];
        return;
    }
    var rem: u8[>..] = [];
    for i in consumed..enc.dec_pending.len {
        rem.push(enc.dec_pending[i]);
    }
    enc.dec_pending = copy(rem);
}

fn qpack_encoder_feed_decoder_stream(
    enc: QpackEncoder&,
    table: QpackDynamicTable&,
    chunk: u8[:]
) -> QpackStatus {
    for i in chunk.len {
        enc.dec_pending.push(chunk[i]);
    }
    var pos: i64 = 0;
    let buf = enc.dec_pending[0..enc.dec_pending.len];
    while pos < buf.len {
        let b = buf[pos];
        var next_pos = pos;
        var val: u64 = 0;
        if (b & 0x80) != 0 {
            if !decode_prefix_int(buf, next_pos, 7, val) {
                break;
            }
            let st = handle_section_ack(enc, table, val as i64);
            if st != QpackStatus.Ok {
                compact_dec_pending(enc, next_pos);
                return st;
            }
        } else if (b & 0x40) != 0 {
            if !decode_prefix_int(buf, next_pos, 6, val) {
                break;
            }
            handle_stream_cancel(enc, table, val as i64);
        } else {
            if !decode_prefix_int(buf, next_pos, 6, val) {
                break;
            }
            if val == 0 || enc.known_received_count + val > table.insert_count {
                compact_dec_pending(enc, next_pos);
                return QpackStatus.DecoderStreamError;
            }
            enc.known_received_count += val;
            recompute_blocked_streams(enc);
        }
        pos = next_pos;
    }
    compact_dec_pending(enc, pos);
    return QpackStatus.Ok;
}
