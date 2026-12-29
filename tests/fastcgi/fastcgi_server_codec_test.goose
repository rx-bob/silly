namespace fastcgi_server_codec_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn test_fragmented_1byte_begin_params_stdin() {
    var tx: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_begin_request(tx, 7, true));
    var p: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_nvp(p, "REQUEST_METHOD", "GET"));
    assert(silly::fcgi_write_nvp(p, "SCRIPT_NAME", "/cgi-bin/env.cgi"));
    assert(silly::fcgi_write_padded_record(tx, silly::FCGI_PARAMS, 7, p[0..p.len]));
    assert(silly::fcgi_write_empty_record(tx, silly::FCGI_PARAMS, 7));
    assert(silly::fcgi_write_stdin_record(tx, 7, "hello=world"));
    assert(silly::fcgi_write_empty_record(tx, silly::FCGI_STDIN, 7));

    var dec = silly::FcgiServerDecoder {
    };
    for i in 0..tx.len {
        assert(silly::fcgi_srv_feed(dec, tx[i..i + 1]));
    }
    assert(dec.begin_seen);
    assert(dec.request_id == 7);
    assert(dec.role == silly::FCGI_RESPONDER);
    assert(dec.keep_conn);
    assert(dec.params_eof);
    assert(dec.stdin_eof);
    assert(!dec.aborted);

    var pos: i64 = 0;
    var nvp = silly::FcgiNvp {
    };
    assert(silly::fcgi_decode_nvp(dec.params_buf[0..dec.params_buf.len], pos, nvp) == silly::FcgiNvpStatus.Ok);
    assert(dec.params_buf[nvp.name_start..nvp.name_start + nvp.name_len] == "REQUEST_METHOD");
    assert(dec.params_buf[nvp.val_start..nvp.val_start + nvp.val_len] == "GET");

    assert(silly::fcgi_decode_nvp(dec.params_buf[0..dec.params_buf.len], pos, nvp) == silly::FcgiNvpStatus.Ok);
    assert(dec.params_buf[nvp.name_start..nvp.name_start + nvp.name_len] == "SCRIPT_NAME");
    assert(dec.params_buf[nvp.val_start..nvp.val_start + nvp.val_len] == "/cgi-bin/env.cgi");

    assert(silly::fcgi_decode_nvp(dec.params_buf[0..dec.params_buf.len], pos, nvp) == silly::FcgiNvpStatus.Eof);
    assert(dec.stdin_buf[0..dec.stdin_buf.len] == "hello=world");
}

fn test_nvp_4byte_and_truncated() {
    var payload: u8[..1024] = [];
    payload.push(0x80);
    payload.push(0x00);
    payload.push(0x00);
    payload.push(0x04);
    payload.push(0x80);
    payload.push(0x00);
    payload.push(0x00);
    payload.push(0x03);
    for b in "TEST" {
        payload.push(b);
    }
    for b in "VAL" {
        payload.push(b);
    }

    var pos: i64 = 0;
    var nvp = silly::FcgiNvp {
    };
    assert(silly::fcgi_decode_nvp(payload[0..payload.len], pos, nvp) == silly::FcgiNvpStatus.Ok);
    assert(payload[nvp.name_start..nvp.name_start + nvp.name_len] == "TEST");
    assert(payload[nvp.val_start..nvp.val_start + nvp.val_len] == "VAL");
    assert(silly::fcgi_decode_nvp(payload[0..payload.len], pos, nvp) == silly::FcgiNvpStatus.Eof);

    var trunc_pos: i64 = 0;
    assert(silly::fcgi_decode_nvp(payload[0..payload.len - 1], trunc_pos, nvp) == silly::FcgiNvpStatus.Invalid);

    var short_len: u8[..4] = [0x80, 0x00];
    var short_pos: i64 = 0;
    assert(silly::fcgi_decode_nvp(short_len[0..short_len.len], short_pos, nvp) == silly::FcgiNvpStatus.Invalid);
}

fn test_roundtrip_stdout_stderr_end_request() {
    var wire: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_stdout_record(wire, 1, "Status: 201 Created\r\nContent-Type: text/plain\r\n\r\n"));
    assert(silly::fcgi_write_stdout_record(wire, 1, "ok-body"));
    assert(silly::fcgi_write_stdout_record(wire, 1, ""));
    assert(silly::fcgi_write_stderr_record(wire, 1, "warn: minor"));
    assert(silly::fcgi_write_stderr_record(wire, 1, ""));
    assert(silly::fcgi_write_end_request(wire, 1, 42, silly::FCGI_REQUEST_COMPLETE));

    var client_dec = silly::FcgiStreamDecoder {
    };
    assert(silly::fcgi_decode_feed(client_dec, wire[0..wire.len]));
    assert(client_dec.stdout_eof);
    assert(client_dec.stderr_eof);
    assert(client_dec.end_request_seen);
    assert(client_dec.app_status == 42);
    assert(client_dec.protocol_status == silly::FCGI_REQUEST_COMPLETE);
    assert(client_dec.head.status_code == 201);
    assert(client_dec.rx_body[0..client_dec.rx_body.len] == "ok-body");
    assert(client_dec.stderr_buf[0..client_dec.stderr_buf.len] == "warn: minor");
}

fn test_abort_get_values_unknown_and_malformed() {
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_abort_request(buf, 3));
    assert(silly::fcgi_write_empty_record(buf, silly::FCGI_GET_VALUES, 0));
    assert(silly::fcgi_write_empty_record(buf, 99, 0));

    var dec = silly::FcgiServerDecoder {
    };
    assert(silly::fcgi_srv_feed(dec, buf[0..buf.len]));
    assert(dec.aborted);
    assert(dec.get_values_seen);
    assert(dec.unknown_type_seen);
    assert(dec.unknown_rec_type == 99);

    var bad_ver: u8[..8] = [2, 1, 0, 1, 0, 8, 0, 0];
    var bad_dec = silly::FcgiServerDecoder {
    };
    assert(!silly::fcgi_srv_feed(bad_dec, bad_ver[0..8]));
    assert(bad_dec.phase == silly::FcgiParsePhase.Failed);
    assert(bad_dec.error == silly::FcgiError.ProtocolError);

    var bad_len: u8[..8] = [1, 1, 0, 1, 0, 4, 0, 0];
    var bad_len_dec = silly::FcgiServerDecoder {
    };
    assert(!silly::fcgi_srv_feed(bad_len_dec, bad_len[0..8]));
    assert(bad_len_dec.phase == silly::FcgiParsePhase.Failed);
}

fn test_server_mgmt_encoders() {
    var unk: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_unknown_type(unk, 77));
    assert(unk.len == 16);
    assert(unk[1] == silly::FCGI_UNKNOWN_TYPE);
    assert(unk[8] == 77);

    var gvr: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_write_get_values_result(gvr, "8", "8"));
    assert(gvr.len >= 16);
    assert(gvr[1] == silly::FCGI_GET_VALUES_RESULT);
    var pos: i64 = 0;
    let clen = ((gvr[4] as i64) << 8) | gvr[5];
    var nvp = silly::FcgiNvp {
    };
    assert(silly::fcgi_decode_nvp(gvr[8..8 + clen], pos, nvp) == silly::FcgiNvpStatus.Ok);
}

fn::main() {
    fastcgi_server_codec_test::test_fragmented_1byte_begin_params_stdin();
    fastcgi_server_codec_test::test_nvp_4byte_and_truncated();
    fastcgi_server_codec_test::test_roundtrip_stdout_stderr_end_request();
    fastcgi_server_codec_test::test_abort_get_values_unknown_and_malformed();
    fastcgi_server_codec_test::test_server_mgmt_encoders();
}
