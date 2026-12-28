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

fn::main() {
    fastcgi_wire_test::test_begin_request();
    fastcgi_wire_test::test_abort_and_empty_record();
    fastcgi_wire_test::test_stdin_padding();
    fastcgi_wire_test::test_nvp_len_and_params_records();
}
