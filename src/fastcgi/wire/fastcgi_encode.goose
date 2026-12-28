namespace silly;

import .fastcgi_wire_types;

fn fcgi_write_header(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    rec_type: u8,
    req_id: u16,
    content_len: u16,
    padding_len: u8
) -> bool {
    if buf.len + FCGI_HEADER_LEN > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    buf.push(FCGI_VERSION_1);
    buf.push(rec_type);
    buf.push(((req_id >> 8) & 0xff) as u8);
    buf.push((req_id & 0xff) as u8);
    buf.push(((content_len >> 8) & 0xff) as u8);
    buf.push((content_len & 0xff) as u8);
    buf.push(padding_len);
    buf.push(0);
    return true;
}

fn fcgi_write_begin_request(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    keep_conn: bool
) -> bool {
    if buf.len + 16 > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    if !fcgi_write_header(buf, FCGI_BEGIN_REQUEST, req_id, 8, 0) {
        return false;
    }
    buf.push(((FCGI_RESPONDER >> 8) & 0xff) as u8);
    buf.push((FCGI_RESPONDER & 0xff) as u8);
    let flags: u8 = if keep_conn {
        FCGI_KEEP_CONN
    } else {
        0
    };
    buf.push(flags);
    for _ in 0..5 {
        buf.push(0);
    }
    return true;
}

fn fcgi_write_abort_request(buf: u8[..FCGI_PARAMS_BUF_MAX]&, req_id: u16) -> bool {
    return fcgi_write_header(buf, FCGI_ABORT_REQUEST, req_id, 0, 0);
}

fn fcgi_write_empty_record(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    rec_type: u8,
    req_id: u16
) -> bool {
    return fcgi_write_header(buf, rec_type, req_id, 0, 0);
}

fn fcgi_write_stdin_record(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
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
        FCGI_STDIN,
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

fn fcgi_write_nvp_len(buf: u8[..FCGI_PARAMS_BUF_MAX]&, len: i64) -> bool {
    if len < 0 {
        return false;
    }
    if len <= 127 {
        if buf.len + 1 > FCGI_PARAMS_BUF_MAX {
            return false;
        }
        buf.push(len as u8);
        return true;
    }
    if buf.len + 4 > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    buf.push((((len >> 24) & 0x7f) | 0x80) as u8);
    buf.push(((len >> 16) & 0xff) as u8);
    buf.push(((len >> 8) & 0xff) as u8);
    buf.push((len & 0xff) as u8);
    return true;
}

fn fcgi_write_nvp(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    name: const u8[:],
    value: const u8[:]
) -> bool {
    let needed = (if name.len <= 127 {
        1
    } else {
        4
    }) + (if value.len <= 127 {
        1
    } else {
        4
    }) + name.len + value.len;
    if buf.len + needed > FCGI_PARAMS_BUF_MAX {
        return false;
    }
    if !fcgi_write_nvp_len(buf, name.len) {
        return false;
    }
    if !fcgi_write_nvp_len(buf, value.len) {
        return false;
    }
    for b in name {
        buf.push(b);
    }
    for b in value {
        buf.push(b);
    }
    return true;
}

fn fcgi_write_params_records(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    params_payload: const u8[:]
) -> bool {
    var offset: i64 = 0;
    while offset < params_payload.len {
        var chunk_len = params_payload.len - offset;
        if chunk_len > FCGI_RECORD_MAX_PAYLOAD {
            chunk_len = FCGI_RECORD_MAX_PAYLOAD;
        }
        let rem = chunk_len % 8;
        let pad_len: i64 = if rem == 0 {
            0
        } else {
            8 - rem
        };
        if buf.len + FCGI_HEADER_LEN + chunk_len + pad_len > FCGI_PARAMS_BUF_MAX {
            return false;
        }
        if !fcgi_write_header(
            buf,
            FCGI_PARAMS,
            req_id,
            chunk_len as u16,
            pad_len as u8
        ) {
            return false;
        }
        for i in offset..(offset + chunk_len) {
            buf.push(params_payload[i]);
        }
        for _ in 0..pad_len {
            buf.push(0);
        }
        offset += chunk_len;
    }
    return fcgi_write_empty_record(buf, FCGI_PARAMS, req_id);
}
