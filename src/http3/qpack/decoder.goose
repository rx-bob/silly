namespace http3_qpack;

import .static_table;
import .table;
import src.http2.hpack.huffman;

struct QpackBlockedEntry {
    stream_id: i64 = 0,
    required_insert_count: u64 = 0,
    active: bool = false,
}

root struct QpackDecoder {
    max_blocked_streams: i64 = 0,
    blocked_count: i64 = 0,
    known_received_count: u64 = 0,
    enc_pending: u8[>..] = [],
    blocked: QpackBlockedEntry[>..] = [],
    last_ric: u64 = 0,
}

fn qpack_decoder_init(dec: QpackDecoder&, max_blocked_streams: i64) {
    dec.max_blocked_streams = max_blocked_streams;
    if dec.max_blocked_streams < 0 {
        dec.max_blocked_streams = 0;
    }
    dec.blocked_count = 0;
    dec.known_received_count = 0;
    dec.enc_pending = [];
    dec.blocked = [];
    dec.last_ric = 0;
}

fn encode_prefix_int_dyn(val: u64, prefix_bits: i64, first_byte_mask: u8, out: u8[>..]&) {
    let mask: u64 = ((1 as u64) << prefix_bits) - 1;
    if val < mask {
        out.push(first_byte_mask | (val as u8));
        return;
    }
    out.push(first_byte_mask | (mask as u8));
    var rem: u64 = val - mask;
    while rem >= 128 {
        out.push(((rem & 0x7f) as u8) | 0x80);
        rem = rem >> 7;
    }
    out.push(rem as u8);
}

// Returns 0 = Ok, 1 = Incomplete, 2 = Error
fn decode_qpack_string_resumable(
    buf: u8[:],
    pos: i64&,
    prefix_bits: i64,
    huffman_bit_mask: u8,
    scratch: u8[..16384]&,
) -> i64 {
    if pos >= buf.len {
        return 1;
    }
    let is_huff = (buf[pos] & huffman_bit_mask) != 0;
    var str_len: u64 = 0;
    if !decode_prefix_int(buf, pos, prefix_bits, str_len) {
        return 1;
    }
    let slen = str_len as i64;
    if slen < 0 || slen > 16384 {
        return 2;
    }
    if pos + slen > buf.len {
        return 1;
    }
    let raw = buf[pos..pos + slen];
    pos += slen;
    scratch.clear();
    if is_huff {
        let res = hpack::decode_huffman(raw, scratch);
        if res != hpack::HpackResult.Ok {
            return 2;
        }
        return 0;
    }
    for b in raw {
        if scratch.len >= 16384 {
            return 2;
        }
        scratch.push(b);
    }
    return 0;
}

fn qpack_decoder_lookup_dyn_name(
    t: QpackDynamicTable&,
    abs_idx: i64,
    name_scratch: u8[..16384]&,
) -> bool {
    if abs_idx < 0 {
        return false;
    }
    var entry = QpackDynEntry {
        ..
    };
    if !qpack_table_get_abs(t, abs_idx as u64, entry) {
        return false;
    }
    name_scratch.clear();
    for i in entry.name_off..entry.name_off + entry.name_len {
        if name_scratch.len >= 16384 {
            return false;
        }
        name_scratch.push(t.bytes[i]);
    }
    return true;
}

fn qpack_decoder_exec_enc_instr(
    table: QpackDynamicTable&,
    buf: u8[:],
    pos: i64&,
    name_scratch: u8[..16384]&,
    val_scratch: u8[..16384]&,
) -> i64 {
    // Returns 0 = Ok, 1 = Incomplete, 2 = EncoderStreamError
    let b = buf[pos];
    if (b & 0x80) != 0 {
        let is_static = (b & 0x40) != 0;
        var name_idx: u64 = 0;
        if !decode_prefix_int(buf, pos, 6, name_idx) {
            return 1;
        }
        let vs = decode_qpack_string_resumable(buf, pos, 7, 0x80, val_scratch);
        if vs != 0 {
            return vs;
        }
        if is_static {
            var se = QpackStaticEntry {
                name: "",
                value: ""
            };
            if !static_table_get(name_idx as i64, se) {
                return 2;
            }
            if !qpack_table_insert(table, se.name, val_scratch[..], false) {
                return 2;
            }
            return 0;
        }
        let abs = qpack_table_rel_to_abs_encoder(table, name_idx);
        if !qpack_decoder_lookup_dyn_name(table, abs, name_scratch) {
            return 2;
        }
        if !qpack_table_insert(table, name_scratch[..], val_scratch[..], false) {
            return 2;
        }
        return 0;
    }
    if (b & 0x40) != 0 {
        let ns = decode_qpack_string_resumable(buf, pos, 5, 0x20, name_scratch);
        if ns != 0 {
            return ns;
        }
        let vs = decode_qpack_string_resumable(buf, pos, 7, 0x80, val_scratch);
        if vs != 0 {
            return vs;
        }
        if !qpack_table_insert(table, name_scratch[..], val_scratch[..], false) {
            return 2;
        }
        return 0;
    }
    if (b & 0x20) != 0 {
        var new_cap: u64 = 0;
        if !decode_prefix_int(buf, pos, 5, new_cap) {
            return 1;
        }
        if !qpack_table_set_capacity(table, new_cap as i64, false) {
            return 2;
        }
        return 0;
    }
    var rel_idx: u64 = 0;
    if !decode_prefix_int(buf, pos, 5, rel_idx) {
        return 1;
    }
    if !qpack_table_duplicate(table, rel_idx, false) {
        return 2;
    }
    return 0;
}

fn qpack_decoder_feed_encoder_stream(
    dec: QpackDecoder&,
    table: QpackDynamicTable&,
    chunk: u8[:],
    dec_instr_out: u8[>..]&,
) -> QpackStatus {
    for b in chunk {
        dec.enc_pending.push(b);
    }
    var max_pending: i64 = 16384;
    if 2 * table.max_capacity > max_pending {
        max_pending = 2 * table.max_capacity;
    }
    if dec.enc_pending.len > max_pending {
        return QpackStatus.EncoderStreamError;
    }

    let prev_insert_count = table.insert_count;
    var name_scratch: u8[..16384] = [];
    var val_scratch: u8[..16384] = [];
    var pos: i64 = 0;
    var consumed: i64 = 0;

    while pos < dec.enc_pending.len {
        let instr_start = pos;
        let rc = qpack_decoder_exec_enc_instr(table, dec.enc_pending[..], pos, name_scratch, val_scratch);
        if rc == 1 {
            pos = instr_start;
            break;
        }
        if rc == 2 {
            return QpackStatus.EncoderStreamError;
        }
        consumed = pos;
    }

    if consumed > 0 {
        if consumed >= dec.enc_pending.len {
            dec.enc_pending = [];
        } else {
            var rem: u8[>..] = [];
            for i in consumed..dec.enc_pending.len {
                rem.push(dec.enc_pending[i]);
            }
            dec.enc_pending = copy(rem);
        }
    }

    if table.insert_count > prev_insert_count {
        let delta = table.insert_count - prev_insert_count;
        encode_prefix_int_dyn(delta, 6, 0x00, dec_instr_out);
        if table.insert_count > dec.known_received_count {
            dec.known_received_count = table.insert_count;
        }
    }
    return QpackStatus.Ok;
}

fn qpack_decoder_decode_ric(table: QpackDynamicTable&, enc_ric: u64, out_ric: u64&) -> bool {
    if enc_ric == 0 {
        out_ric = 0;
        return true;
    }
    let max_entries = (table.max_capacity as u64) / 32;
    if max_entries == 0 {
        return false;
    }
    let full_range = 2 * max_entries;
    if enc_ric > full_range {
        return false;
    }
    let max_value = table.insert_count + max_entries;
    let max_wrapped = (max_value / full_range) * full_range;
    var ric = max_wrapped + enc_ric - 1;
    if ric > max_value {
        if ric <= full_range {
            return false;
        }
        ric -= full_range;
    }
    if ric == 0 {
        return false;
    }
    out_ric = ric;
    return true;
}

fn qpack_decoder_track_blocked(dec: QpackDecoder&, stream_id: i64, ric: u64) -> bool {
    for i in dec.blocked.len {
        if dec.blocked[i].active && dec.blocked[i].stream_id == stream_id {
            dec.blocked[i].required_insert_count = ric;
            return true;
        }
    }
    if dec.blocked_count >= dec.max_blocked_streams {
        return false;
    }
    for i in dec.blocked.len {
        if !dec.blocked[i].active {
            dec.blocked[i].stream_id = stream_id;
            dec.blocked[i].required_insert_count = ric;
            dec.blocked[i].active = true;
            dec.blocked_count += 1;
            return true;
        }
    }
    dec.blocked.push(QpackBlockedEntry {
        stream_id: stream_id,
        required_insert_count: ric,
        active: true,
    });
    dec.blocked_count += 1;
    return true;
}

fn qpack_decoder_release_blocked(dec: QpackDecoder&, stream_id: i64) {
    for i in dec.blocked.len {
        if dec.blocked[i].active && dec.blocked[i].stream_id == stream_id {
            dec.blocked[i].active = false;
            if dec.blocked_count > 0 {
                dec.blocked_count -= 1;
            }
            return;
        }
    }
}

fn qpack_decoder_append_dyn_field(
    table: QpackDynamicTable&,
    abs_idx: i64,
    ric: u64,
    val_override: u8[:],
    has_val_override: bool,
    out: QpackFieldSection&,
) -> QpackStatus {
    if abs_idx < 0 || (abs_idx as u64) >= ric || (abs_idx as u64) < table.dropped_count {
        return QpackStatus.DecompressionFailed;
    }
    var entry = QpackDynEntry {
        ..
    };
    if !qpack_table_get_abs(table, abs_idx as u64, entry) {
        return QpackStatus.DecompressionFailed;
    }
    let name = table.bytes[entry.name_off..entry.name_off + entry.name_len];
    if has_val_override {
        return append_field(out, name, val_override);
    }
    let val = table.bytes[entry.val_off..entry.val_off + entry.val_len];
    return append_field(out, name, val);
}

fn qpack_decoder_decode_name_ref_field(
    table: QpackDynamicTable&,
    input: u8[:],
    pos: i64&,
    base: u64,
    ric: u64,
    val_scratch: u8[..16384]&,
    out: QpackFieldSection&,
) -> QpackStatus {
    let is_static = (input[pos] & 0x10) != 0;
    var idx: u64 = 0;
    if !decode_prefix_int(input, pos, 4, idx) {
        return QpackStatus.DecompressionFailed;
    }
    let vst = decode_qpack_string(input, pos, 7, 0x80, val_scratch);
    if vst != QpackStatus.Ok {
        return vst;
    }
    if is_static {
        var se = QpackStaticEntry {
            name: "",
            value: ""
        };
        if !static_table_get(idx as i64, se) {
            return QpackStatus.DecompressionFailed;
        }
        return append_field(out, se.name, val_scratch[..]);
    }
    let abs = qpack_table_rel_to_abs_section(base, idx);
    return qpack_decoder_append_dyn_field(table, abs, ric, val_scratch[..], true, out);
}

fn qpack_decoder_decode_field_line(
    table: QpackDynamicTable&,
    input: u8[:],
    pos: i64&,
    base: u64,
    ric: u64,
    name_scratch: u8[..16384]&,
    val_scratch: u8[..16384]&,
    out: QpackFieldSection&,
) -> QpackStatus {
    let b = input[pos];
    if (b & 0x80) != 0 {
        let is_static = (b & 0x40) != 0;
        var idx: u64 = 0;
        if !decode_prefix_int(input, pos, 6, idx) {
            return QpackStatus.DecompressionFailed;
        }
        if is_static {
            var se = QpackStaticEntry {
                name: "",
                value: ""
            };
            if !static_table_get(idx as i64, se) {
                return QpackStatus.DecompressionFailed;
            }
            return append_field(out, se.name, se.value);
        }
        let abs = qpack_table_rel_to_abs_section(base, idx);
        return qpack_decoder_append_dyn_field(table, abs, ric, val_scratch[0..0], false, out);
    }
    if (b & 0x40) != 0 {
        return qpack_decoder_decode_name_ref_field(table, input, pos, base, ric, val_scratch, out);
    }
    if (b & 0x20) != 0 {
        let nst = decode_qpack_string(input, pos, 3, 0x08, name_scratch);
        if nst != QpackStatus.Ok {
            return nst;
        }
        let vst = decode_qpack_string(input, pos, 7, 0x80, val_scratch);
        if vst != QpackStatus.Ok {
            return vst;
        }
        return append_field(out, name_scratch[..], val_scratch[..]);
    }
    if (b & 0x10) != 0 {
        var idx: u64 = 0;
        if !decode_prefix_int(input, pos, 4, idx) {
            return QpackStatus.DecompressionFailed;
        }
        let abs = qpack_table_post_base_to_abs(base, idx);
        return qpack_decoder_append_dyn_field(table, abs as i64, ric, val_scratch[0..0], false, out);
    }
    var idx: u64 = 0;
    if !decode_prefix_int(input, pos, 3, idx) {
        return QpackStatus.DecompressionFailed;
    }
    let vst = decode_qpack_string(input, pos, 7, 0x80, val_scratch);
    if vst != QpackStatus.Ok {
        return vst;
    }
    let abs = qpack_table_post_base_to_abs(base, idx);
    return qpack_decoder_append_dyn_field(table, abs as i64, ric, val_scratch[..], true, out);
}

fn qpack_decoder_decode_section(
    dec: QpackDecoder&,
    table: QpackDynamicTable&,
    stream_id: i64,
    input: u8[:],
    max_size: i64,
    out: QpackFieldSection&,
    dec_instr_out: u8[>..]&,
) -> QpackStatus {
    out.fields.clear();
    out.buf.clear();
    out.field_section_size = 0;
    out.max_field_section_size = max_size;

    var pos: i64 = 0;
    var enc_ric: u64 = 0;
    if !decode_prefix_int(input, pos, 8, enc_ric) {
        return QpackStatus.DecompressionFailed;
    }
    var ric: u64 = 0;
    if !qpack_decoder_decode_ric(table, enc_ric, ric) {
        return QpackStatus.DecompressionFailed;
    }
    if pos >= input.len {
        return QpackStatus.DecompressionFailed;
    }
    let sign = (input[pos] & 0x80) != 0;
    var delta_base: u64 = 0;
    if !decode_prefix_int(input, pos, 7, delta_base) {
        return QpackStatus.DecompressionFailed;
    }
    var base: u64 = 0;
    if !sign {
        base = ric + delta_base;
    } else {
        if delta_base + 1 > ric {
            return QpackStatus.DecompressionFailed;
        }
        base = ric - delta_base - 1;
    }

    if ric > table.insert_count {
        if !qpack_decoder_track_blocked(dec, stream_id, ric) {
            return QpackStatus.DecompressionFailed;
        }
        dec.last_ric = ric;
        return QpackStatus.Blocked;
    }

    var name_scratch: u8[..16384] = [];
    var val_scratch: u8[..16384] = [];
    while pos < input.len {
        let st = qpack_decoder_decode_field_line(table, input, pos, base, ric, name_scratch, val_scratch, out);
        if st != QpackStatus.Ok {
            return st;
        }
    }

    if ric > 0 {
        qpack_decoder_release_blocked(dec, stream_id);
        if ric > dec.known_received_count {
            dec.known_received_count = ric;
        }
        encode_prefix_int_dyn(stream_id as u64, 7, 0x80, dec_instr_out);
    }
    dec.last_ric = ric;
    return QpackStatus.Ok;
}

fn qpack_decoder_cancel_stream(
    dec: QpackDecoder&,
    stream_id: i64,
    dec_instr_out: u8[>..]&,
) {
    qpack_decoder_release_blocked(dec, stream_id);
    encode_prefix_int_dyn(stream_id as u64, 6, 0x40, dec_instr_out);
}
