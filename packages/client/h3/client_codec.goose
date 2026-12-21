namespace h3_session_pool;

const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;

enum H3RespPhase {
    ExpectHeaders,
    InBody,
    Done,
    Failed,
}

root struct H3ResponseOutput {
    info_headers: u8[>..] = [],
    final_headers: u8[>..] = [],
    body: u8[>..] = [],
    trailers: u8[>..] = [],
    dec_instructions: u8[>..] = [],
    has_final_headers: bool = false,
    has_trailers: bool = false,
}

struct H3ResponseStreamDecoder {
    phase: H3RespPhase = H3RespPhase.ExpectHeaders,
    error_code: u64 = http3_wire::H3_NO_ERROR,
    status_code: i64 = 0,
    info_count: i64 = 0,
    stream_id: i64 = 0,
    frame_dec: http3_wire::FrameDecoder = http3_wire::frame_decoder_new(16384),
    section: http3_qpack::QpackFieldSection = http3_qpack::qpack_field_section_init(16384),
}

struct H3PeerUniStream {
    stream_id: u64 = 0,
    has_type: bool = false,
    stream_type: u64 = 0,
    type_buf: u8[8] = [0; 8],
    type_len: i64 = 0,
    frame_dec: http3_wire::FrameDecoder = http3_wire::frame_decoder_new(16384),
    failed: bool = false,
    error_code: u64 = http3_wire::H3_NO_ERROR,
}

fn append_bytes(out: u8[>..]&, data: u8[:]) {
    for b in data {
        out.push(b);
    }
}

fn append_varint(out: u8[>..]&, val: u64) {
    let enc = http3_wire::encode_varint_bytes(val);
    for i in enc.len {
        out.push(enc[i]);
    }
}

fn h3_encode_client_control_stream(settings: http3_wire::Http3Settings, out: u8[>..]&) {
    append_varint(out, http3_wire::STREAM_CONTROL);
    let frame = http3_wire::encode_local_settings_full(
        settings.max_field_section_size,
        settings.qpack_max_table_capacity,
        settings.qpack_blocked_streams,
    );
    for i in frame.len {
        out.push(frame[i]);
    }
}

fn h3_encode_qpack_stream_header(stream_type: u64, out: u8[>..]&) {
    append_varint(out, stream_type);
}

fn to_lower_ascii(b: u8) -> u8 {
    if b >= 'A' && b <= 'Z' {
        return b + 32;
    }
    return b;
}

fn eq_lower(a: u8[:], b: u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if to_lower_ascii(a[i]) != b[i] {
            return false;
        }
    }
    return true;
}

fn is_forbidden_hop_header(name: u8[:], val: u8[:], is_request: bool) -> bool {
    if eq_lower(name, "connection") || eq_lower(name, "keep-alive") || eq_lower(name, "proxy-connection")
        || eq_lower(name, "transfer-encoding") || eq_lower(name, "upgrade")
    {
        return true;
    }
    if is_request && eq_lower(name, "host") {
        return true;
    }
    return is_request && eq_lower(name, "te") && !eq_lower(val, "trailers");
}

fn trim_ows(s: u8[:]) -> u8[:] {
    var start: i64 = 0;
    while start < s.len && (s[start] == ' ' || s[start] == '\t') {
        start += 1;
    }
    var end: i64 = s.len;
    while end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r') {
        end -= 1;
    }
    return s[start..end];
}

fn append_lower_header_line(line: u8[:], qbuf: u8[..16384]&) {
    var colon: i64 = -1;
    for i in line.len {
        if line[i] == ':' {
            colon = i;
            break;
        }
    }
    if colon <= 0 {
        return;
    }
    let name = trim_ows(line[..colon]);
    let val = trim_ows(line[colon + 1..]);
    if name.len == 0 || name[0] == ':' {
        return;
    }
    if is_forbidden_hop_header(name, val, true) {
        return;
    }
    var lower_name: u8[..256] = [];
    for i in name.len {
        if lower_name.len < 256 {
            lower_name.push(to_lower_ascii(name[i]));
        }
    }
    http3_qpack::encode_qpack_literal(lower_name[..], val, qbuf);
}

fn h3_encode_request_headers(method: u8[:], authority: u8[:], path: u8[:], raw_headers: u8[:], out: u8[>..]&) -> bool {
    var qbuf: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(qbuf);
    http3_qpack::encode_qpack_literal(":method", method, qbuf);
    http3_qpack::encode_qpack_literal(":scheme", "https", qbuf);
    http3_qpack::encode_qpack_literal(":authority", authority, qbuf);
    http3_qpack::encode_qpack_literal(":path", path, qbuf);
    var pos: i64 = 0;
    while pos < raw_headers.len {
        var end = pos;
        while end < raw_headers.len && raw_headers[end] != '\n' {
            end += 1;
        }
        let line = trim_ows(raw_headers[pos..end]);
        if line.len > 0 {
            append_lower_header_line(line, qbuf);
        }
        pos = end + 1;
    }
    append_varint(out, http3_wire::FRAME_HEADERS);
    append_varint(out, qbuf.len as u64);
    for i in qbuf.len {
        out.push(qbuf[i]);
    }
    return true;
}

fn h3_encode_data_frame(payload: u8[:], out: u8[>..]&) -> bool {
    append_varint(out, http3_wire::FRAME_DATA);
    append_varint(out, payload.len as u64);
    append_bytes(out, payload);
    return true;
}

fn h3_resp_decoder_new(stream_id: i64, max_field_section: i64) -> H3ResponseStreamDecoder {
    return H3ResponseStreamDecoder {
        stream_id: stream_id,
        frame_dec: http3_wire::frame_decoder_new(max_field_section),
        section: http3_qpack::qpack_field_section_init(max_field_section),
        ..
    };
}

fn parse_status_code(val: u8[:]) -> i64 {
    if val.len != 3 {
        return -1;
    }
    var code: i64 = 0;
    for i in 3 {
        let c = val[i];
        if c < '0' || c > '9' {
            return -1;
        }
        code = code * 10 + (c - '0');
    }
    if code < 100 || code > 599 {
        return -1;
    }
    return code;
}

fn has_uppercase(s: u8[:]) -> bool {
    for b in s {
        if b >= 'A' && b <= 'Z' {
            return true;
        }
    }
    return false;
}

fn append_status_line(status: i64, out: u8[>..]&) {
    append_bytes(out, "HTTP/3 ");
    out.push(('0' + ((status / 100) % 10)) as u8);
    out.push(('0' + ((status / 10) % 10)) as u8);
    out.push(('0' + (status % 10)) as u8);
    append_bytes(out, "\r\n");
}

fn validate_and_serialize_headers(
    sec: http3_qpack::QpackFieldSection&,
    is_trailers: bool,
    out_status: i64&,
    out: u8[>..]&
) -> bool {
    var status: i64 = -1;
    for i in sec.fields.len {
        let f = sec.fields[i];
        let name = sec.buf[f.name_off..f.name_off + f.name_len];
        let val = sec.buf[f.value_off..f.value_off + f.value_len];
        if has_uppercase(name) {
            return false;
        }
        if name.len > 0 && name[0] == ':' {
            if is_trailers || !eq_lower(name, ":status") || status != -1 {
                return false;
            }
            status = parse_status_code(val);
            if status < 0 {
                return false;
            }
        } else if is_forbidden_hop_header(name, val, false) {
            return false;
        }
    }
    if !is_trailers {
        if status < 0 {
            return false;
        }
        out_status = status;
        append_status_line(status, out);
    }
    for i in sec.fields.len {
        let f = sec.fields[i];
        let name = sec.buf[f.name_off..f.name_off + f.name_len];
        if name.len > 0 && name[0] == ':' {
            continue;
        }
        let val = sec.buf[f.value_off..f.value_off + f.value_len];
        append_bytes(out, name);
        append_bytes(out, ": ");
        append_bytes(out, val);
        append_bytes(out, "\r\n");
    }
    if !is_trailers {
        append_bytes(out, "\r\n");
    }
    return true;
}

fn resp_fail(dec: H3ResponseStreamDecoder&, code: u64) -> bool {
    dec.phase = H3RespPhase.Failed;
    dec.error_code = code;
    return false;
}

fn uni_fail(s: H3PeerUniStream&, code: u64) -> bool {
    s.failed = true;
    s.error_code = code;
    return false;
}

fn handle_resp_headers(
    dec: H3ResponseStreamDecoder&,
    qpack_dec: http3_qpack::QpackDecoder&,
    qpack_tbl: http3_qpack::QpackDynamicTable&,
    payload: u8[:],
    out: H3ResponseOutput&,
) -> bool {
    dec.section = http3_qpack::qpack_field_section_init(16384);
    let qst = http3_qpack::qpack_decoder_decode_section(
        qpack_dec,
        qpack_tbl,
        dec.stream_id,
        payload,
        dec.section,
        out.dec_instructions,
    );
    if qst != http3_qpack::QpackStatus.Ok {
        return resp_fail(dec, QPACK_DECOMPRESSION_FAILED);
    }
    let is_trailers = dec.phase == H3RespPhase.InBody;
    var status: i64 = 0;
    var tmp: u8[>..] = [];
    if !validate_and_serialize_headers(dec.section, is_trailers, status, tmp) {
        return resp_fail(dec, http3_wire::H3_MESSAGE_ERROR);
    }
    if is_trailers {
        append_bytes(out.trailers, tmp[..]);
        out.has_trailers = true;
        dec.phase = H3RespPhase.Done;
        return true;
    }
    if status < 200 {
        dec.info_count += 1;
        append_bytes(out.info_headers, tmp[..]);
        return true;
    }
    dec.status_code = status;
    append_bytes(out.final_headers, tmp[..]);
    out.has_final_headers = true;
    dec.phase = H3RespPhase.InBody;
    return true;
}

fn h3_resp_decoder_feed(
    dec: H3ResponseStreamDecoder&,
    qpack_dec: http3_qpack::QpackDecoder&,
    qpack_tbl: http3_qpack::QpackDynamicTable&,
    chunk: u8[:],
    out: H3ResponseOutput&,
) -> bool {
    if dec.phase == H3RespPhase.Failed {
        return false;
    }
    var pos: i64 = 0;
    while pos < chunk.len {
        let step = http3_wire::frame_decoder_step(dec.frame_dec, chunk[pos..]);
        pos += step.consumed;
        if step.status == http3_wire::FrameDecodeStatus.NeedMore {
            break;
        }
        if step.status == http3_wire::FrameDecodeStatus.FrameTooLarge
            || step.status == http3_wire::FrameDecodeStatus.InvalidState
        {
            return resp_fail(dec, http3_wire::H3_FRAME_ERROR);
        }
        if step.status == http3_wire::FrameDecodeStatus.Skipped {
            continue;
        }
        if step.header.kind == http3_wire::FRAME_HEADERS {
            if dec.phase == H3RespPhase.Done {
                return resp_fail(dec, http3_wire::H3_FRAME_UNEXPECTED);
            }
            if !handle_resp_headers(dec, qpack_dec, qpack_tbl, step.payload[..], out) {
                return false;
            }
        } else if step.header.kind == http3_wire::FRAME_DATA {
            if dec.phase != H3RespPhase.InBody {
                return resp_fail(dec, http3_wire::H3_FRAME_UNEXPECTED);
            }
            append_bytes(out.body, step.payload[..]);
        } else {
            return resp_fail(dec, http3_wire::H3_FRAME_UNEXPECTED);
        }
    }
    return true;
}

fn h3_peer_uni_stream_new(stream_id: u64, max_frame_bytes: i64) -> H3PeerUniStream {
    return H3PeerUniStream {
        stream_id: stream_id,
        frame_dec: http3_wire::frame_decoder_new(max_frame_bytes),
        ..
    };
}

fn feed_uni_control(s: H3PeerUniStream&, ctrl: http3_wire::Http3ControlState&, chunk: u8[:]) -> bool {
    var pos: i64 = 0;
    while pos < chunk.len {
        let step = http3_wire::frame_decoder_step(s.frame_dec, chunk[pos..]);
        pos += step.consumed;
        if step.status == http3_wire::FrameDecodeStatus.NeedMore {
            break;
        }
        if step.status == http3_wire::FrameDecodeStatus.FrameTooLarge
            || step.status == http3_wire::FrameDecodeStatus.InvalidState
        {
            return uni_fail(s, http3_wire::H3_FRAME_ERROR);
        }
        if step.status == http3_wire::FrameDecodeStatus.Skipped {
            continue;
        }
        let res = http3_wire::control_on_frame(ctrl, step.header.kind, step.payload[..]);
        if !res.ok {
            return uni_fail(s, res.error_code);
        }
    }
    return true;
}

fn h3_peer_uni_stream_feed(
    s: H3PeerUniStream&,
    ctrl: http3_wire::Http3ControlState&,
    qpack_dec: http3_qpack::QpackDecoder&,
    qpack_tbl: http3_qpack::QpackDynamicTable&,
    chunk: u8[:],
) -> bool {
    if s.failed {
        return false;
    }
    var pos: i64 = 0;
    if !s.has_type {
        while pos < chunk.len && s.type_len < 8 {
            s.type_buf[s.type_len] = chunk[pos];
            s.type_len += 1;
            pos += 1;
            let vd = http3_wire::decode_varint(s.type_buf[..s.type_len]);
            if vd.status == http3_wire::VarintStatus.Overflow {
                return uni_fail(s, http3_wire::H3_GENERAL_PROTOCOL_ERROR);
            }
            if vd.status == http3_wire::VarintStatus.Ok {
                s.stream_type = vd.value;
                s.has_type = true;
                let reg = http3_wire::control_register_unidi_stream(ctrl, s.stream_id, s.stream_type);
                if !reg.ok {
                    return uni_fail(s, reg.error_code);
                }
                break;
            }
        }
    }
    if !s.has_type || pos >= chunk.len {
        return true;
    }
    let rem = chunk[pos..];
    if s.stream_type == http3_wire::STREAM_CONTROL {
        return feed_uni_control(s, ctrl, rem);
    }
    if s.stream_type == http3_wire::STREAM_QPACK_ENCODER {
        var dec_instr_out: u8[>..] = [];
        let qst = http3_qpack::qpack_decoder_feed_encoder_stream(
            qpack_dec, qpack_tbl, rem, dec_instr_out);
        if qst != http3_qpack::QpackStatus.Ok {
            return uni_fail(s, QPACK_ENCODER_STREAM_ERROR);
        }
    }
    return true;
}
