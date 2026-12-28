namespace fastcgi_wire_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn test_begin_request() {
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_begin_request(buf, 1, true));
    assert(buf.len == 16);
    assert(buf[0] == 1);
    assert(buf[1] == 1);
    assert(buf[2] == 0);
    assert(buf[3] == 1);
    assert(buf[4] == 0);
    assert(buf[5] == 8);
    assert(buf[6] == 0);
    assert(buf[7] == 0);
    assert(buf[8] == 0);
    assert(buf[9] == 1);
    assert(buf[10] == 1);
    for i in 11..16 {
        assert(buf[i] == 0);
    }

    var buf_no_keep: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_begin_request(buf_no_keep, 1, false));
    assert(buf_no_keep.len == 16);
    assert(buf_no_keep[10] == 0);
}

fn test_abort_and_empty_record() {
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_abort_request(buf, 1));
    assert(buf.len == 8);
    assert(buf[0] == silly::FCGI_VERSION_1);
    assert(buf[1] == silly::FCGI_ABORT_REQUEST);
    assert(buf[3] == 1);
    assert(buf[4] == 0);
    assert(buf[5] == 0);
}

fn test_stdin_padding() {
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_stdin_record(buf, 1, "abc"));
    assert(buf.len == 8 + 3 + 5);
    assert(buf[1] == silly::FCGI_STDIN);
    assert(buf[4] == 0);
    assert(buf[5] == 3);
    assert(buf[6] == 5);
    assert(buf[8] == 'a');
    assert(buf[9] == 'b');
    assert(buf[10] == 'c');
    for i in 11..16 {
        assert(buf[i] == 0);
    }
}

fn test_nvp_len_and_params_records() {
    var len_buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_nvp_len(len_buf, 127));
    assert(len_buf.len == 1);
    assert(len_buf[0] == 127);

    len_buf.clear();
    assert(silly::fcgi_write_nvp_len(len_buf, 128));
    assert(len_buf.len == 4);
    assert(len_buf[0] == 0x80);
    assert(len_buf[1] == 0x00);
    assert(len_buf[2] == 0x00);
    assert(len_buf[3] == 0x80);

    var out: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_params_records(out, 1, "hello"));
    assert(out.len == 8 + 5 + 3 + 8);
    assert(out[1] == silly::FCGI_PARAMS);
    assert(out[5] == 5);
    assert(out[6] == 3);
    let term_off = out.len - 8;
    assert(out[term_off] == silly::FCGI_VERSION_1);
    assert(out[term_off + 1] == silly::FCGI_PARAMS);
    assert(out[term_off + 4] == 0);
    assert(out[term_off + 5] == 0);
}

fn push_fcgi_rec(
    out: u8[..silly::FCGI_PARAMS_BUF_MAX]&,
    rec_type: u8,
    req_id: u16,
    payload: const u8[:],
    pad_len: u8
) {
    assert(silly::fcgi_write_header(out, rec_type, req_id, payload.len as u16, pad_len));
    for i in 0..payload.len {
        out.push(payload[i]);
    }
    for _ in 0..(pad_len as i64) {
        out.push(0);
    }
}

fn push_end_request(
    out: u8[..silly::FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    app_status: u32,
    proto_status: u8
) {
    assert(silly::fcgi_write_header(out, silly::FCGI_END_REQUEST, req_id, 8, 0));
    out.push(((app_status >> 24) & 0xff) as u8);
    out.push(((app_status >> 16) & 0xff) as u8);
    out.push(((app_status >> 8) & 0xff) as u8);
    out.push((app_status & 0xff) as u8);
    out.push(proto_status);
    out.push(0);
    out.push(0);
    out.push(0);
}

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in 0..a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn test_decode_whole_and_1byte() {
    var stream: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    var stdout_data: u8[..256] = [];
    stdout_data.append("Status: 201 Created\r\nContent-Type: text/plain\r\n");
    stdout_data.append("Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nConnection: close\r\n");
    stdout_data.append("X-Reproxy-URL: http://127.0.0.1/x\r\n\r\nhello world");
    push_fcgi_rec(stream, silly::FCGI_STDOUT, 1, stdout_data, 3);
    push_fcgi_rec(stream, silly::FCGI_STDERR, 1, "warn1\n", 2);
    push_fcgi_rec(stream, silly::FCGI_STDOUT, 1, "", 0);
    push_fcgi_rec(stream, silly::FCGI_STDERR, 1, "", 0);
    push_end_request(stream, 1, 0, silly::FCGI_REQUEST_COMPLETE);

    var dec_whole = silly::FcgiStreamDecoder {
    };
    assert(silly::fcgi_decode_feed(dec_whole, stream[0..stream.len]));
    assert(dec_whole.head.head_complete);
    assert(dec_whole.head.status_code == 201);
    assert(dec_whole.stdout_eof);
    assert(dec_whole.stderr_eof);
    assert(dec_whole.end_request_seen);
    assert(dec_whole.app_status == 0);
    assert(bytes_eq(dec_whole.rx_body[0..dec_whole.rx_body.len], "hello world"));
    assert(bytes_eq(dec_whole.stderr_buf[0..dec_whole.stderr_buf.len], "warn1\n"));
    assert(dec_whole.head.fields.len == 4);
    assert(bytes_eq(silly::fcgi_head_field_name(dec_whole.head, 0), "Content-Type"));
    assert(bytes_eq(silly::fcgi_head_field_name(dec_whole.head, 1), "Set-Cookie"));
    assert(bytes_eq(silly::fcgi_head_field_value(dec_whole.head, 1), "a=1"));
    assert(bytes_eq(silly::fcgi_head_field_name(dec_whole.head, 2), "Set-Cookie"));
    assert(bytes_eq(silly::fcgi_head_field_value(dec_whole.head, 2), "b=2"));
    assert(bytes_eq(silly::fcgi_head_field_name(dec_whole.head, 3), "X-Reproxy-URL"));

    var dec_1b = silly::FcgiStreamDecoder {
    };
    for i in 0..stream.len {
        assert(silly::fcgi_decode_feed(dec_1b, stream[i..(i + 1)]));
    }
    assert(dec_1b.head.head_complete);
    assert(dec_1b.head.status_code == 201);
    assert(dec_1b.stdout_eof);
    assert(dec_1b.stderr_eof);
    assert(dec_1b.end_request_seen);
    assert(bytes_eq(dec_1b.rx_body[0..dec_1b.rx_body.len], "hello world"));
    assert(dec_1b.head.fields.len == 4);
}

fn test_head_lf_and_location_default() {
    var head = silly::FcgiResponseHead {
    };
    let raw = "Location: /next\nTransfer-Encoding: chunked\nKeep-Alive: timeout=5\nUpgrade: h2c\nTE: trailers\n\nbody";
    let used = silly::fcgi_head_feed(head, raw);
    assert(head.head_complete);
    assert(!head.failed);
    assert(head.status_code == 302);
    assert(head.fields.len == 1);
    assert(bytes_eq(silly::fcgi_head_field_name(head, 0), "Location"));
    assert(bytes_eq(raw[used..raw.len], "body"));
}

fn test_malformed_records_and_headers() {
    var bad_ver: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_header(bad_ver, silly::FCGI_STDOUT, 1, 0, 0));
    bad_ver[0] = 2;
    var d1 = silly::FcgiStreamDecoder {
    };
    assert(!silly::fcgi_decode_feed(d1, bad_ver[0..bad_ver.len]));
    assert(d1.error == silly::FcgiError.ProtocolError);

    var bad_req: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_header(bad_req, silly::FCGI_STDOUT, 2, 0, 0));
    var d2 = silly::FcgiStreamDecoder {
    };
    assert(!silly::fcgi_decode_feed(d2, bad_req[0..bad_req.len]));
    assert(d2.error == silly::FcgiError.ProtocolError);

    var bad_type: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_header(bad_type, silly::FCGI_BEGIN_REQUEST, 1, 8, 0));
    var d3 = silly::FcgiStreamDecoder {
    };
    assert(!silly::fcgi_decode_feed(d3, bad_type[0..bad_type.len]));
    assert(d3.error == silly::FcgiError.ProtocolError);

    var bad_proto: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    push_end_request(bad_proto, 1, 0, silly::FCGI_OVERLOADED);
    var d4 = silly::FcgiStreamDecoder {
    };
    assert(!silly::fcgi_decode_feed(d4, bad_proto[0..bad_proto.len]));
    assert(d4.error == silly::FcgiError.ProtocolStatus);

    var h1 = silly::FcgiResponseHead {
    };
    let _ = silly::fcgi_head_feed(h1, "Status: 999 Bad\r\n\r\n");
    assert(h1.failed);
    assert(h1.error == silly::FcgiError.InvalidHead);

    var h2 = silly::FcgiResponseHead {
    };
    let _ = silly::fcgi_head_feed(h2, "Content-Length: 10\r\nContent-Length: 20\r\n\r\n");
    assert(h2.failed);
    assert(h2.error == silly::FcgiError.InvalidHead);

    var h3 = silly::FcgiResponseHead {
    };
    let _ = silly::fcgi_head_feed(h3, "X-Test: a\r\n folded\r\n\r\n");
    assert(h3.failed);
    assert(h3.error == silly::FcgiError.InvalidHead);
}

fn::main() {
    fastcgi_wire_test::test_begin_request();
    fastcgi_wire_test::test_abort_and_empty_record();
    fastcgi_wire_test::test_stdin_padding();
    fastcgi_wire_test::test_nvp_len_and_params_records();
    fastcgi_wire_test::test_decode_whole_and_1byte();
    fastcgi_wire_test::test_head_lf_and_location_default();
    fastcgi_wire_test::test_malformed_records_and_headers();
}
