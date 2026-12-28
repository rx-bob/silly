namespace silly;

import .fastcgi_response_head;
import .fastcgi_wire_types;

const FCGI_RX_BODY_MAX: i64 = 65536;
const FCGI_STDERR_BUF_MAX: i64 = 4096;

struct FcgiStreamDecoder {
    phase: FcgiParsePhase = FcgiParsePhase.Header,
    header_buf: u8[..FCGI_HEADER_LEN] = [],
    end_buf: u8[..8] = [],
    header: FcgiHeader = FcgiHeader {
    },
    payload_remaining: i64 = 0,
    padding_remaining: i64 = 0,
    stdout_eof: bool = false,
    stderr_eof: bool = false,
    end_request_seen: bool = false,
    app_status: i32 = 0,
    protocol_status: u8 = 0,
    error: FcgiError = FcgiError.None,
    head: FcgiResponseHead = FcgiResponseHead {
    },
    rx_body: u8[..FCGI_RX_BODY_MAX] = [],
    stderr_buf: u8[..FCGI_STDERR_BUF_MAX] = [],
}

fn fcgi_decode_fail(dec: FcgiStreamDecoder&, err: FcgiError) -> bool {
    dec.phase = FcgiParsePhase.Failed;
    dec.error = err;
    return false;
}

fn fcgi_decode_header(dec: FcgiStreamDecoder&) -> bool {
    let ver = dec.header_buf[0];
    let rtype = dec.header_buf[1];
    let req_id: u16 = (((dec.header_buf[2] as u16) << 8) | (dec.header_buf[3] as u16));
    let clen: u16 = (((dec.header_buf[4] as u16) << 8) | (dec.header_buf[5] as u16));
    let plen = dec.header_buf[6];
    let res = dec.header_buf[7];

    if ver != FCGI_VERSION_1 {
        return fcgi_decode_fail(dec, FcgiError.ProtocolError);
    }
    if req_id != 1 {
        return fcgi_decode_fail(dec, FcgiError.ProtocolError);
    }
    if rtype != FCGI_STDOUT && rtype != FCGI_STDERR && rtype != FCGI_END_REQUEST {
        return fcgi_decode_fail(dec, FcgiError.ProtocolError);
    }
    if rtype == FCGI_END_REQUEST && clen != 8 {
        return fcgi_decode_fail(dec, FcgiError.ProtocolError);
    }

    dec.header = FcgiHeader {
        version: ver,
        rec_type: rtype,
        request_id: req_id,
        content_length: clen,
        padding_length: plen,
        reserved: res,
    };
    dec.payload_remaining = clen as i64;
    dec.padding_remaining = plen as i64;
    dec.header_buf.clear();

    if dec.payload_remaining == 0 {
        if rtype == FCGI_STDOUT {
            dec.stdout_eof = true;
        } else if rtype == FCGI_STDERR {
            dec.stderr_eof = true;
        }
        if dec.padding_remaining > 0 {
            dec.phase = FcgiParsePhase.Padding;
        } else {
            dec.phase = FcgiParsePhase.Header;
        }
    } else {
        dec.phase = FcgiParsePhase.Payload;
    }
    return true;
}

fn fcgi_decode_stdout_chunk(dec: FcgiStreamDecoder&, chunk: const u8[:]) -> bool {
    var pos: i64 = 0;
    if !dec.head.head_complete {
        let used = fcgi_head_feed(dec.head, chunk);
        if dec.head.failed {
            return fcgi_decode_fail(dec, dec.head.error);
        }
        pos = used;
    }
    if pos < chunk.len {
        let rem = chunk.len - pos;
        if dec.rx_body.len + rem > FCGI_RX_BODY_MAX {
            return fcgi_decode_fail(dec, FcgiError.BufferLimit);
        }
        for i in pos..chunk.len {
            dec.rx_body.push(chunk[i]);
        }
    }
    return true;
}

fn fcgi_decode_stderr_chunk(dec: FcgiStreamDecoder&, chunk: const u8[:]) {
    for i in 0..chunk.len {
        if dec.stderr_buf.len < FCGI_STDERR_BUF_MAX {
            dec.stderr_buf.push(chunk[i]);
        }
    }
}

fn fcgi_decode_end_request(dec: FcgiStreamDecoder&) -> bool {
    let b0 = dec.end_buf[0] as u32;
    let b1 = dec.end_buf[1] as u32;
    let b2 = dec.end_buf[2] as u32;
    let b3 = dec.end_buf[3] as u32;
    let raw_status: u32 = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    dec.app_status = raw_status as i32;
    dec.protocol_status = dec.end_buf[4];
    dec.end_request_seen = true;
    dec.end_buf.clear();

    if dec.protocol_status != FCGI_REQUEST_COMPLETE {
        return fcgi_decode_fail(dec, FcgiError.ProtocolStatus);
    }
    return true;
}

fn fcgi_decode_step_header(dec: FcgiStreamDecoder&, data: const u8[:], pos: i64&) -> bool {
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
        return fcgi_decode_header(dec);
    }
    return true;
}

fn fcgi_decode_step_payload(dec: FcgiStreamDecoder&, data: const u8[:], pos: i64&) -> bool {
    let avail = data.len - pos;
    let take = if avail < dec.payload_remaining {
        avail
    } else {
        dec.payload_remaining
    };
    let chunk = data[pos..(pos + take)];
    pos += take;
    dec.payload_remaining -= take;

    let rtype = dec.header.rec_type;
    if rtype == FCGI_STDOUT {
        if !fcgi_decode_stdout_chunk(dec, chunk) {
            return false;
        }
    } else if rtype == FCGI_STDERR {
        fcgi_decode_stderr_chunk(dec, chunk);
    } else if rtype == FCGI_END_REQUEST {
        for i in 0..chunk.len {
            dec.end_buf.push(chunk[i]);
        }
        if dec.payload_remaining == 0 {
            if !fcgi_decode_end_request(dec) {
                return false;
            }
        }
    }

    if dec.payload_remaining == 0 {
        if dec.padding_remaining > 0 {
            dec.phase = FcgiParsePhase.Padding;
        } else {
            dec.phase = FcgiParsePhase.Header;
        }
    }
    return true;
}

fn fcgi_decode_feed(dec: FcgiStreamDecoder&, data: const u8[:]) -> bool {
    if dec.phase == FcgiParsePhase.Failed {
        return false;
    }

    var pos: i64 = 0;
    while pos < data.len {
        if dec.phase == FcgiParsePhase.Header {
            if !fcgi_decode_step_header(dec, data, pos) {
                return false;
            }
        } else if dec.phase == FcgiParsePhase.Payload {
            if !fcgi_decode_step_payload(dec, data, pos) {
                return false;
            }
        } else if dec.phase == FcgiParsePhase.Padding {
            let avail = data.len - pos;
            let take = if avail < dec.padding_remaining {
                avail
            } else {
                dec.padding_remaining
            };
            pos += take;
            dec.padding_remaining -= take;
            if dec.padding_remaining == 0 {
                dec.phase = FcgiParsePhase.Header;
            }
        } else {
            return false;
        }
    }

    return true;
}
