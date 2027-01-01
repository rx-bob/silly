namespace silly;

import src.policy.acl.acl_codec;
import src.policy.dos_detector.dos_eval;
import src.policy.dos_detector.dos_types;
import src.policy.header_rewrite.header_rewrite_types;
import src.response.informational;

const DOS_RECORD_BYTES: i64 = 53;
const DOS_HDR_ENTRY_BYTES: i64 = 16;

fn is_dos_detector_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.DosDetector;
}

fn dos_pack_i64_le(out: u8[>..]&, v: i64) {
    let u = v as u64;
    out.push((u & 255) as u8);
    out.push(((u >> 8) & 255) as u8);
    out.push(((u >> 16) & 255) as u8);
    out.push(((u >> 24) & 255) as u8);
    out.push(((u >> 32) & 255) as u8);
    out.push(((u >> 40) & 255) as u8);
    out.push(((u >> 48) & 255) as u8);
    out.push(((u >> 56) & 255) as u8);
}

fn dos_read_i64_le(bytes: const u8[:], off: i64) -> i64 {
    let b0 = bytes[off] as u64;
    let b1 = (bytes[off + 1] as u64) << 8;
    let b2 = (bytes[off + 2] as u64) << 16;
    let b3 = (bytes[off + 3] as u64) << 24;
    let b4 = (bytes[off + 4] as u64) << 32;
    let b5 = (bytes[off + 5] as u64) << 40;
    let b6 = (bytes[off + 6] as u64) << 48;
    let b7 = (bytes[off + 7] as u64) << 56;
    return (b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7) as i64;
}

fn dos_patch_i32_le(out: u8[>..]&, off: i64, v: i32) {
    let u = v as u32;
    out[off] = (u & 255) as u8;
    out[off + 1] = ((u >> 8) & 255) as u8;
    out[off + 2] = ((u >> 16) & 255) as u8;
    out[off + 3] = ((u >> 24) & 255) as u8;
}

fn dos_pack_config(out: u8[>..]&, cfg: DosDetectorConfig) -> i64 {
    let body_span = acl_pack_bytes_span(out, cfg.body);
    var hdr_name_offs: i64[8] = [0; 8];
    var hdr_name_lens: i64[8] = [0; 8];
    var hdr_val_offs: i64[8] = [0; 8];
    var hdr_val_lens: i64[8] = [0; 8];
    let hdr_count = cfg.headers.len;
    for i in hdr_count {
        let h = cfg.headers[i];
        let n_span = acl_pack_bytes_span(out, h.name);
        let v_span = acl_pack_bytes_span(out, h.value);
        hdr_name_offs[i] = n_span.offset;
        hdr_name_lens[i] = n_span.len;
        hdr_val_offs[i] = v_span.offset;
        hdr_val_lens[i] = v_span.len;
    }
    let hdr_table_off = out.len;
    for i in hdr_count {
        acl_pack_i32_le(out, hdr_name_offs[i] as i32);
        acl_pack_i32_le(out, hdr_name_lens[i] as i32);
        acl_pack_i32_le(out, hdr_val_offs[i] as i32);
        acl_pack_i32_le(out, hdr_val_lens[i] as i32);
    }
    let record_off = out.len;
    acl_pack_i32_le(out, -1 as i32);
    dos_pack_i64_le(out, cfg.period_ms);
    dos_pack_i64_le(out, cfg.threshold);
    dos_pack_i64_le(out, cfg.ban_period_ms);
    acl_pack_i32_le(out, cfg.cache_size as i32);
    acl_pack_i32_le(out, cfg.status_code);
    var flags: u8 = 0;
    if cfg.forwarded {
        flags = flags | 1;
    }
    if cfg.retry_after {
        flags = flags | 2;
    }
    out.push(flags);
    acl_pack_i32_le(out, body_span.offset as i32);
    acl_pack_i32_le(out, body_span.len as i32);
    acl_pack_i32_le(out, hdr_count as i32);
    acl_pack_i32_le(out, hdr_table_off as i32);
    return record_off;
}

fn dos_packed_table_id(bytes: const u8[:], record_off: i64) -> i64 {
    return acl_read_i32_le(bytes, record_off);
}

fn dos_packed_period_ms(bytes: const u8[:], record_off: i64) -> i64 {
    return dos_read_i64_le(bytes, record_off + 4);
}

fn dos_packed_threshold(bytes: const u8[:], record_off: i64) -> i64 {
    return dos_read_i64_le(bytes, record_off + 12);
}

fn dos_packed_ban_period_ms(bytes: const u8[:], record_off: i64) -> i64 {
    return dos_read_i64_le(bytes, record_off + 20);
}

fn dos_packed_cache_size(bytes: const u8[:], record_off: i64) -> i64 {
    return acl_read_i32_le(bytes, record_off + 28);
}

fn dos_packed_status(bytes: const u8[:], record_off: i64) -> u16 {
    let raw = acl_read_i32_le(bytes, record_off + 32) as i64;
    return if raw > 0 {
        raw as u16
    } else {
        429
    };
}

fn dos_packed_forwarded(bytes: const u8[:], record_off: i64) -> bool {
    return (bytes[record_off + 36] & 1) != 0;
}

fn dos_packed_retry_after(bytes: const u8[:], record_off: i64) -> bool {
    return (bytes[record_off + 36] & 2) != 0;
}

fn dos_packed_body(bytes: const u8[:], record_off: i64) -> const u8[:] {
    let body_off = acl_read_i32_le(bytes, record_off + 37) as i64;
    let body_len = acl_read_i32_le(bytes, record_off + 41) as i64;
    return acl_bytes_slice(bytes, body_off, body_len);
}

fn write_dos_packed_response<A, S>(
    routed: Context<A, S> & ,
    bytes: const u8[:],
    record_off: i64,
    decision: DosDecision
) -> bool {
    let status = if decision.status_code != 0 {
        decision.status_code
    } else {
        dos_packed_status(bytes, record_off)
    };
    if begin_response(routed.response, status) != ResponseError.None {
        return false;
    }
    if dos_packed_retry_after(bytes, record_off) && decision.retry_after_ms > 0 {
        var retry_buf: u8[..24] = [];
        dos_format_retry_after_seconds(decision.retry_after_ms, retry_buf);
        if retry_buf.len > 0 {
            if add_header(routed.response, "Retry-After", retry_buf) != ResponseError.None {
                return false;
            }
        }
    }
    var has_content_type = false;
    let hdr_count = acl_read_i32_le(bytes, record_off + 45) as i64;
    let hdr_table_off = acl_read_i32_le(bytes, record_off + 49) as i64;
    for i in hdr_count {
        let e_off = hdr_table_off + i * DOS_HDR_ENTRY_BYTES;
        let name = acl_bytes_slice(
            bytes,
            acl_read_i32_le(bytes, e_off) as i64,
            acl_read_i32_le(bytes, e_off + 4) as i64
        );
        let value = acl_bytes_slice(
            bytes,
            acl_read_i32_le(bytes, e_off + 8) as i64,
            acl_read_i32_le(bytes, e_off + 12) as i64
        );
        if header_name_equal(name, "Content-Type") {
            has_content_type = true;
        }
        if add_header(routed.response, name, value) != ResponseError.None {
            return false;
        }
    }
    let body = dos_packed_body(bytes, record_off);
    if body.len > 0 && !has_content_type {
        if add_header(routed.response, "Content-Type", "text/plain; charset=utf-8") != ResponseError.None {
            return false;
        }
    }
    if body.len > 0 {
        if append_body(routed.response, body) != ResponseError.None {
            return false;
        }
    }
    return prepare_response(routed.response) == ResponseError.None;
}
