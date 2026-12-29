namespace silly;

import .fastcgi_encode;
import .fastcgi_wire_types;

enum FcgiNvpStatus {
    Ok,
    Eof,
    Invalid,
}

struct FcgiNvp {
    name_start: i64 = 0,
    name_len: i64 = 0,
    val_start: i64 = 0,
    val_len: i64 = 0,
}

struct FcgiServerRecord {
    rec_type: u8 = 0,
    request_id: u16 = 0,
    role: u16 = 0,
    keep_conn: bool = false,
}

struct FcgiServerDecoder {
    phase: FcgiParsePhase = FcgiParsePhase.Header,
    header_buf: u8[..FCGI_HEADER_LEN] = [],
    begin_buf: u8[..8] = [],
    header: FcgiHeader = FcgiHeader {
    },
    payload_remaining: i64 = 0,
    padding_remaining: i64 = 0,
    begin_seen: bool = false,
    request_id: u16 = 0,
    role: u16 = 0,
    keep_conn: bool = false,
    params_eof: bool = false,
    stdin_eof: bool = false,
    aborted: bool = false,
    get_values_seen: bool = false,
    unknown_type_seen: bool = false,
    unknown_rec_type: u8 = 0,
    error: FcgiError = FcgiError.None,
    params_buf: u8[..FCGI_PARAMS_BUF_MAX] = [],
    stdin_buf: u8[..FCGI_PARAMS_BUF_MAX] = [],
    last_record: FcgiServerRecord = FcgiServerRecord {
    },
}

fn fcgi_srv_fail(dec: FcgiServerDecoder&, err: FcgiError) -> bool {
    dec.phase = FcgiParsePhase.Failed;
    dec.error = err;
    return false;
}

fn fcgi_srv_finish_record_or_pad(dec: FcgiServerDecoder&) {
    if dec.padding_remaining > 0 {
        dec.phase = FcgiParsePhase.Padding;
    } else {
        dec.phase = FcgiParsePhase.Header;
    }
}

fn fcgi_srv_decode_header(dec: FcgiServerDecoder&) -> bool {
    let ver = dec.header_buf[0];
    let rtype = dec.header_buf[1];
    let req_id: u16 = ((dec.header_buf[2] as u16) << 8) | dec.header_buf[3];
    let clen: u16 = ((dec.header_buf[4] as u16) << 8) | dec.header_buf[5];
    let plen = dec.header_buf[6];
    let res = dec.header_buf[7];

    if ver != FCGI_VERSION_1 {
        return fcgi_srv_fail(dec, FcgiError.ProtocolError);
    }
    if rtype == FCGI_BEGIN_REQUEST && clen != 8 {
        return fcgi_srv_fail(dec, FcgiError.ProtocolError);
    }

    dec.header = FcgiHeader {
        version: ver,
        rec_type: rtype,
        request_id: req_id,
        content_length: clen,
        padding_length: plen,
        reserved: res,
    };
    dec.payload_remaining = clen;
    dec.padding_remaining = plen;
    dec.header_buf.clear();

    if rtype == FCGI_ABORT_REQUEST {
        dec.aborted = true;
        dec.last_record = FcgiServerRecord {
            rec_type: rtype,
            request_id: req_id,
            role: dec.role,
            keep_conn: dec.keep_conn,
        };
    } else if rtype == FCGI_GET_VALUES {
        dec.get_values_seen = true;
        dec.last_record = FcgiServerRecord {
            rec_type: rtype,
            request_id: req_id,
            role: 0,
            keep_conn: false,
        };
    } else if rtype != FCGI_BEGIN_REQUEST && rtype != FCGI_PARAMS && rtype != FCGI_STDIN && rtype != FCGI_DATA {
        dec.unknown_type_seen = true;
        dec.unknown_rec_type = rtype;
        dec.last_record = FcgiServerRecord {
            rec_type: rtype,
            request_id: req_id,
            role: 0,
            keep_conn: false,
        };
    }

    if dec.payload_remaining == 0 {
        if rtype == FCGI_PARAMS {
            dec.params_eof = true;
        } else if rtype == FCGI_STDIN {
            dec.stdin_eof = true;
        }
        fcgi_srv_finish_record_or_pad(dec);
    } else {
        if rtype == FCGI_BEGIN_REQUEST {
            dec.begin_buf.clear();
        }
        dec.phase = FcgiParsePhase.Payload;
    }
    return true;
}

fn fcgi_srv_decode_payload_chunk(dec: FcgiServerDecoder&, chunk: const u8[:]) -> bool {
    let rtype = dec.header.rec_type;
    if rtype == FCGI_BEGIN_REQUEST {
        for b in chunk {
            if dec.begin_buf.len < 8 {
                dec.begin_buf.push(b);
            }
        }
        if dec.payload_remaining == 0 {
            let role: u16 = ((dec.begin_buf[0] as u16) << 8) | dec.begin_buf[1];
            let flags = dec.begin_buf[2];
            let keep = (flags & FCGI_KEEP_CONN) != 0;
            dec.begin_seen = true;
            dec.request_id = dec.header.request_id;
            dec.role = role;
            dec.keep_conn = keep;
            dec.last_record = FcgiServerRecord {
                rec_type: rtype,
                request_id: dec.header.request_id,
                role: role,
                keep_conn: keep,
            };
        }
        return true;
    }
    if rtype == FCGI_PARAMS {
        if dec.params_buf.len + chunk.len > FCGI_PARAMS_BUF_MAX {
            return fcgi_srv_fail(dec, FcgiError.ParamsLimit);
        }
        for b in chunk {
            dec.params_buf.push(b);
        }
        return true;
    }
    if rtype == FCGI_STDIN {
        if dec.stdin_buf.len + chunk.len > FCGI_PARAMS_BUF_MAX {
            return fcgi_srv_fail(dec, FcgiError.BufferLimit);
        }
        for b in chunk {
            dec.stdin_buf.push(b);
        }
        return true;
    }
    return true;
}

fn fcgi_srv_feed(dec: FcgiServerDecoder&, data: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos < data.len {
        if dec.phase == FcgiParsePhase.Failed {
            return false;
        }
        if dec.phase == FcgiParsePhase.Header {
            let need = FCGI_HEADER_LEN - dec.header_buf.len;
            let avail = data.len - pos;
            let take = if avail < need {
                avail
            } else {
                need
            };
            for i in 0..take {
                dec.header_buf.push(data[pos + i]);
            }
            pos += take;
            if dec.header_buf.len == FCGI_HEADER_LEN {
                if !fcgi_srv_decode_header(dec) {
                    return false;
                }
            }
        } else if dec.phase == FcgiParsePhase.Payload {
            let avail = data.len - pos;
            let take = if avail < dec.payload_remaining {
                avail
            } else {
                dec.payload_remaining
            };
            dec.payload_remaining -= take;
            if !fcgi_srv_decode_payload_chunk(dec, data[pos..pos + take]) {
                return false;
            }
            pos += take;
            if dec.payload_remaining == 0 {
                fcgi_srv_finish_record_or_pad(dec);
            }
        } else if dec.phase == FcgiParsePhase.Padding {
            let avail = data.len - pos;
            let take = if avail < dec.padding_remaining {
                avail
            } else {
                dec.padding_remaining
            };
            dec.padding_remaining -= take;
            pos += take;
            if dec.padding_remaining == 0 {
                dec.phase = FcgiParsePhase.Header;
            }
        } else {
            return true;
        }
    }
    return true;
}

fn fcgi_decode_nvp_len(payload: const u8[:], pos: i64&, out_len: i64&) -> bool {
    if pos >= payload.len {
        return false;
    }
    let b0 = payload[pos];
    if (b0 & 0x80) == 0 {
        out_len = b0;
        pos += 1;
        return true;
    }
    if pos + 4 > payload.len {
        return false;
    }
    let b1 = payload[pos + 1] as i64;
    let b2 = payload[pos + 2] as i64;
    let b3 = payload[pos + 3] as i64;
    let hi = (b0 & 0x7f) as i64;
    out_len = (hi << 24) | (b1 << 16) | (b2 << 8) | b3;
    pos += 4;
    return true;
}

fn fcgi_decode_nvp(payload: const u8[:], pos: i64&, out: FcgiNvp&) -> FcgiNvpStatus {
    if pos < 0 || pos > payload.len {
        return FcgiNvpStatus.Invalid;
    }
    if pos == payload.len {
        return FcgiNvpStatus.Eof;
    }
    var nlen: i64 = 0;
    var vlen: i64 = 0;
    if !fcgi_decode_nvp_len(payload, pos, nlen) {
        return FcgiNvpStatus.Invalid;
    }
    if !fcgi_decode_nvp_len(payload, pos, vlen) {
        return FcgiNvpStatus.Invalid;
    }
    if nlen < 0 || vlen < 0 || nlen > payload.len - pos {
        return FcgiNvpStatus.Invalid;
    }
    let nstart = pos;
    pos += nlen;
    if vlen > payload.len - pos {
        return FcgiNvpStatus.Invalid;
    }
    let vstart = pos;
    pos += vlen;
    out = FcgiNvp {
        name_start: nstart,
        name_len: nlen,
        val_start: vstart,
        val_len: vlen,
    };
    return FcgiNvpStatus.Ok;
}

fn fcgi_write_padded_record(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    rec_type: u8,
    req_id: u16,
    chunk: const u8[:]
) -> bool {
    if chunk.len > FCGI_RECORD_MAX_PAYLOAD {
        return false;
    }
    let rem = chunk.len % 8;
    let pad_len: i64 = if rem == 0 {
        0
    } else {
        8 - rem
    };
    if buf.len + FCGI_HEADER_LEN + chunk.len + pad_len > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    if !fcgi_write_header(
        buf,
        rec_type,
        req_id,
        chunk.len as u16,
        pad_len as u8
    ) {
        return false;
    }
    for b in chunk {
        buf.push(b);
    }
    for _ in 0..pad_len {
        buf.push(0);
    }
    return true;
}

fn fcgi_write_stdout_record(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    chunk: const u8[:]
) -> bool {
    return fcgi_write_padded_record(buf, FCGI_STDOUT, req_id, chunk);
}

fn fcgi_write_stderr_record(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    chunk: const u8[:]
) -> bool {
    return fcgi_write_padded_record(buf, FCGI_STDERR, req_id, chunk);
}

fn fcgi_write_end_request(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    app_status: i32,
    protocol_status: u8
) -> bool {
    if buf.len + 16 > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    if !fcgi_write_header(buf, FCGI_END_REQUEST, req_id, 8, 0) {
        return false;
    }
    let st = app_status as u32;
    buf.push(((st >> 24) & 0xff) as u8);
    buf.push(((st >> 16) & 0xff) as u8);
    buf.push(((st >> 8) & 0xff) as u8);
    buf.push((st & 0xff) as u8);
    buf.push(protocol_status);
    for _ in 0..3 {
        buf.push(0);
    }
    return true;
}

fn fcgi_write_unknown_type(buf: u8[..FCGI_PARAMS_BUF_MAX]&, unknown_rec_type: u8) -> bool {
    if buf.len + 16 > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    if !fcgi_write_header(buf, FCGI_UNKNOWN_TYPE, 0, 8, 0) {
        return false;
    }
    buf.push(unknown_rec_type);
    for _ in 0..7 {
        buf.push(0);
    }
    return true;
}

fn fcgi_write_get_values_result(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    max_conns: const u8[:],
    max_reqs: const u8[:]
) -> bool {
    var payload: u8[..FCGI_PARAMS_BUF_MAX] = [];
    if !fcgi_write_nvp_len(payload, 14) {
        return false;
    }
    if !fcgi_write_nvp_len(payload, max_conns.len) {
        return false;
    }
    for b in "FCGI_MAX_CONNS" {
        if payload.len >= FCGI_PARAMS_BUF_MAX {
            return false;
        }
        payload.push(b);
    }
    for b in max_conns {
        if payload.len >= FCGI_PARAMS_BUF_MAX {
            return false;
        }
        payload.push(b);
    }
    if !fcgi_write_nvp_len(payload, 13) {
        return false;
    }
    if !fcgi_write_nvp_len(payload, max_reqs.len) {
        return false;
    }
    for b in "FCGI_MAX_REQS" {
        if payload.len >= FCGI_PARAMS_BUF_MAX {
            return false;
        }
        payload.push(b);
    }
    for b in max_reqs {
        if payload.len >= FCGI_PARAMS_BUF_MAX {
            return false;
        }
        payload.push(b);
    }
    if !fcgi_write_nvp_len(payload, 15) || !fcgi_write_nvp_len(payload, 1) {
        return false;
    }
    for b in "FCGI_MPXS_CONNS" {
        if payload.len >= FCGI_PARAMS_BUF_MAX {
            return false;
        }
        payload.push(b);
    }
    if payload.len >= FCGI_PARAMS_BUF_MAX {
        return false;
    }
    payload.push('0');
    return fcgi_write_padded_record(buf, FCGI_GET_VALUES_RESULT, 0, payload[0..payload.len]);
}
