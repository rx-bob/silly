namespace http3_qpack;

import .static_table;
import src.http2.hpack.huffman;

let QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
let QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
let QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;
let DEFAULT_MAX_FIELD_SECTION_SIZE: i64 = 16384;

enum QpackStatus {
    Ok,
    DecompressionFailed,
    FieldSectionTooLarge,
    OutputLimit,
    Blocked,
    EncoderStreamError,
    DecoderStreamError,
}

struct QpackFieldSpan {
    name_off: i64,
    name_len: i64,
    value_off: i64,
    value_len: i64,
}

struct QpackFieldSection {
    fields: QpackFieldSpan[..128],
    buf: u8[..16384],
    field_section_size: i64,
    max_field_section_size: i64,
}

fn qpack_field_section_init(max_size: i64) -> QpackFieldSection {
    return QpackFieldSection {
        fields: [],
        buf: [],
        field_section_size: 0,
        max_field_section_size: max_size,
    };
}

fn decode_prefix_int(buf: u8[:], pos: i64&, prefix_bits: i64, out_val: u64&) -> bool {
    if pos >= buf.len {
        return false;
    }
    let mask: u64 = ((1 as u64) << prefix_bits) - 1;
    var val: u64 = buf[pos] & mask;
    pos += 1;
    if val < mask {
        out_val = val;
        return true;
    }
    var shift: i64 = 0;
    while pos < buf.len {
        let b = buf[pos];
        pos += 1;
        if shift >= 56 {
            return false;
        }
        val += ((b & 0x7f) as u64) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            out_val = val;
            return true;
        }
    }
    return false;
}

fn encode_prefix_int(val: u64, prefix_bits: i64, first_byte_mask: u8, out: u8[..16384]&) {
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

fn decode_qpack_string(
    buf: u8[:],
    pos: i64&,
    prefix_bits: i64,
    huffman_bit_mask: u8,
    scratch: u8[..16384]&,
) -> QpackStatus {
    if pos >= buf.len {
        return QpackStatus.DecompressionFailed;
    }
    let is_huff = (buf[pos] & huffman_bit_mask) != 0;
    var str_len: u64 = 0;
    if !decode_prefix_int(buf, pos, prefix_bits, str_len) {
        return QpackStatus.DecompressionFailed;
    }
    let slen = str_len as i64;
    if slen < 0 || pos + slen > buf.len {
        return QpackStatus.DecompressionFailed;
    }
    let raw = buf[pos..pos + slen];
    pos += slen;
    scratch.clear();
    if is_huff {
        let res = hpack::decode_huffman(raw, scratch);
        if res != hpack::HpackResult.Ok {
            return QpackStatus.DecompressionFailed;
        }
        return QpackStatus.Ok;
    }
    for b in raw {
        if scratch.len >= 16384 {
            return QpackStatus.OutputLimit;
        }
        scratch.push(b);
    }
    return QpackStatus.Ok;
}

fn append_field(
    out: QpackFieldSection&,
    name: const u8[:],
    value: const u8[:],
) -> QpackStatus {
    let entry_size = name.len + value.len + 32;
    if out.field_section_size + entry_size > out.max_field_section_size {
        return QpackStatus.FieldSectionTooLarge;
    }
    if out.fields.len >= 128 || out.buf.len + name.len + value.len > 16384 {
        return QpackStatus.OutputLimit;
    }
    out.field_section_size += entry_size;
    let name_off = out.buf.len;
    for b in name {
        out.buf.push(b);
    }
    let value_off = out.buf.len;
    for b in value {
        out.buf.push(b);
    }
    out.fields.push(QpackFieldSpan {
        name_off: name_off,
        name_len: name.len,
        value_off: value_off,
        value_len: value.len,
    });
    return QpackStatus.Ok;
}

fn decode_qpack_field_section(
    input: u8[:],
    max_size: i64,
    out: QpackFieldSection&,
) -> QpackStatus {
    out = qpack_field_section_init(max_size);
    var pos: i64 = 0;
    var ric: u64 = 0;
    if !decode_prefix_int(input, pos, 8, ric) || ric != 0 {
        return QpackStatus.DecompressionFailed;
    }
    if pos >= input.len {
        return QpackStatus.DecompressionFailed;
    }
    let sign_bit = (input[pos] & 0x80) != 0;
    var delta_base: u64 = 0;
    if !decode_prefix_int(input, pos, 7, delta_base) || sign_bit || delta_base != 0 {
        return QpackStatus.DecompressionFailed;
    }
    var name_buf: u8[..16384] = [];
    var val_buf: u8[..16384] = [];
    while pos < input.len {
        let st = decode_field_line(input, pos, name_buf, val_buf, out);
        if st != QpackStatus.Ok {
            return st;
        }
    }
    return QpackStatus.Ok;
}

fn decode_field_line(
    input: u8[:],
    pos: i64&,
    name_buf: u8[..16384]&,
    val_buf: u8[..16384]&,
    out: QpackFieldSection&,
) -> QpackStatus {
    let first = input[pos];
    if (first & 0x80) != 0 {
        if (first & 0x40) == 0 {
            return QpackStatus.DecompressionFailed;
        }
        var idx: u64 = 0;
        if !decode_prefix_int(input, pos, 6, idx) {
            return QpackStatus.DecompressionFailed;
        }
        var entry = QpackStaticEntry {
            name: "",
            value: ""
        };
        if !static_table_get(idx as i64, entry) {
            return QpackStatus.DecompressionFailed;
        }
        return append_field(out, entry.name, entry.value);
    }
    if (first & 0x40) != 0 {
        if (first & 0x10) == 0 {
            return QpackStatus.DecompressionFailed;
        }
        var idx: u64 = 0;
        if !decode_prefix_int(input, pos, 4, idx) {
            return QpackStatus.DecompressionFailed;
        }
        var entry = QpackStaticEntry {
            name: "",
            value: ""
        };
        if !static_table_get(idx as i64, entry) {
            return QpackStatus.DecompressionFailed;
        }
        let vst = decode_qpack_string(input, pos, 7, 0x80, val_buf);
        if vst != QpackStatus.Ok {
            return vst;
        }
        return append_field(out, entry.name, val_buf[..]);
    }
    if (first & 0x20) != 0 {
        let nst = decode_qpack_string(input, pos, 3, 0x08, name_buf);
        if nst != QpackStatus.Ok {
            return nst;
        }
        let vst = decode_qpack_string(input, pos, 7, 0x80, val_buf);
        if vst != QpackStatus.Ok {
            return vst;
        }
        return append_field(out, name_buf[..], val_buf[..]);
    }
    return QpackStatus.DecompressionFailed;
}

fn encode_qpack_prefix(out: u8[..16384]&) {
    out.push(0x00);
    out.push(0x00);
}

fn encode_qpack_indexed_static(index: i64, out: u8[..16384]&) {
    encode_prefix_int(index as u64, 6, 0xc0, out);
}

fn encode_qpack_literal_name_ref_static(name_index: i64, value: u8[:], out: u8[..16384]&) {
    encode_prefix_int(name_index as u64, 4, 0x50, out);
    encode_prefix_int(value.len as u64, 7, 0x00, out);
    for b in value {
        out.push(b);
    }
}

fn encode_qpack_literal(name: u8[:], value: u8[:], out: u8[..16384]&) {
    encode_prefix_int(name.len as u64, 3, 0x20, out);
    for b in name {
        out.push(b);
    }
    encode_prefix_int(value.len as u64, 7, 0x00, out);
    for b in value {
        out.push(b);
    }
}
