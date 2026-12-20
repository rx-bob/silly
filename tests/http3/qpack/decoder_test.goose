namespace qpack_decoder_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_field(sec: http3_qpack::QpackFieldSection&, idx: i64, expected_name: u8[:], expected_val: u8[:]) {
    assert(idx < sec.fields.len);
    let f = sec.fields[idx];
    let n = sec.buf[f.name_off..f.name_off + f.name_len];
    let v = sec.buf[f.value_off..f.value_off + f.value_len];
    assert(n == expected_name);
    assert(v == expected_val);
}

fn test_encoder_stream_1byte_chunks_and_all_4_instructions() {
    var dec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(dec, 4);
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(tbl, 4096);
    var dec_out: u8[>..] = [];

    // 1. Set Dynamic Table Capacity = 220 (001xxxxx -> 0x3f, 220-31=189 -> 0xbd, 0x01)
    // 2. Insert With Literal Name: "custom-key" = "custom-value"
    //    01Hxxxxx: H=0, len=10 -> 0x4a, "custom-key", len=12 -> 0x0c, "custom-value"
    // 3. Insert With Name Reference (static idx 1 = ":authority", val "example.com")
    //    1Txxxxxx: T=1, idx=1 -> 0xc1, len=11 -> 0x0b, "example.com"
    // 4. Duplicate rel_idx=1 ("custom-key": "custom-value")
    //    000xxxxx: rel=1 -> 0x01
    var stream: u8[>..] = [];
    stream.push(0x3f);
    stream.push(0xbd);
    stream.push(0x01);

    stream.push(0x4a);
    for b in "custom-key" {
        stream.push(b);
    }
    stream.push(0x0c);
    for b in "custom-value" {
        stream.push(b);
    }

    stream.push(0xc1);
    stream.push(0x0b);
    for b in "example.com" {
        stream.push(b);
    }

    stream.push(0x01);

    // Feed 1 byte at a time
    for i in stream.len {
        let st = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, stream[i..i + 1], dec_out);
        assert(st == http3_qpack::QpackStatus.Ok);
    }

    assert(tbl.capacity == 220);
    assert(tbl.insert_count == 3);
    assert(dec.enc_pending.len == 0);
    // Insert Count Increment instructions were emitted
    assert(dec_out.len >= 3);
}

fn test_all_5_field_line_representations_and_post_base() {
    var dec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(dec, 4);
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(tbl, 4096);
    var dec_out: u8[>..] = [];

    var enc: u8[>..] = [0x3f, 0xbd, 0x01];
    enc.push(0x43);
    for b in "x-a" {
        enc.push(b);
    }
    enc.push(0x01);
    enc.push(0x31);
    enc.push(0x43);
    for b in "x-b" {
        enc.push(b);
    }
    enc.push(0x01);
    enc.push(0x32);
    let fed = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, enc[..], dec_out);
    assert(fed == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 2);

    var sec_bytes: u8[>..] = [0x03, 0x80, 0xd1, 0x80, 0x10, 0x40, 0x08];
    for b in "override" {
        sec_bytes.push(b);
    }
    sec_bytes.push(0x00);
    sec_bytes.push(0x05);
    for b in "pbval" {
        sec_bytes.push(b);
    }
    sec_bytes.push(0x25);
    for b in "x-lit" {
        sec_bytes.push(b);
    }
    sec_bytes.push(0x01);
    sec_bytes.push(0x76);

    var sec = http3_qpack::qpack_field_section_init(16384);
    var ack_out: u8[>..] = [];
    let st = http3_qpack::qpack_decoder_decode_section(dec, tbl, 4, sec_bytes[..], sec, ack_out);
    assert(st == http3_qpack::QpackStatus.Ok);
    assert(sec.fields.len == 6);
    assert_field(sec, 0, ":method", "GET");
    assert_field(sec, 1, "x-a", "1");
    assert_field(sec, 2, "x-b", "2");
    assert_field(sec, 3, "x-a", "override");
    assert_field(sec, 4, "x-b", "pbval");
    assert_field(sec, 5, "x-lit", "v");
    assert(ack_out.len == 1);
    assert(ack_out[0] == 0x84);
}

fn test_blocked_streams_unblock_and_cancel() {
    var dec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(dec, 1);
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(tbl, 4096);
    var dec_out: u8[>..] = [];
    var sec = http3_qpack::qpack_field_section_init(16384);

    // Section requiring RIC = 1 (enc_ric = 2), Base = 1 (S=0, delta=0): indexed dyn rel=0 (abs 0)
    let sec_bytes: u8[3] = [0x02, 0x00, 0x80];
    let st1 = http3_qpack::qpack_decoder_decode_section(dec, tbl, 0, sec_bytes[..], sec, dec_out);
    assert(st1 == http3_qpack::QpackStatus.Blocked);
    assert(dec.blocked_count == 1);

    // Second stream exceeds max_blocked_streams (1) -> DecompressionFailed
    let st2 = http3_qpack::qpack_decoder_decode_section(dec, tbl, 4, sec_bytes[..], sec, dec_out);
    assert(st2 == http3_qpack::QpackStatus.DecompressionFailed);

    // Feed insert for abs 0
    var enc: u8[>..] = [0x3f, 0xbd, 0x01, 0x43];
    for b in "x-k" {
        enc.push(b);
    }
    enc.push(0x01);
    enc.push(0x76);
    assert(http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, enc[..], dec_out) == http3_qpack::QpackStatus.Ok);

    var ack_out: u8[>..] = [];
    let st3 = http3_qpack::qpack_decoder_decode_section(dec, tbl, 0, sec_bytes[..], sec, ack_out);
    assert(st3 == http3_qpack::QpackStatus.Ok);
    assert(dec.blocked_count == 0);
    assert(ack_out.len == 1);
    assert(ack_out[0] == 0x80);
    assert_field(sec, 0, "x-k", "v");

    let sec_ric2: u8[3] = [0x03, 0x00, 0x80];
    let st_blk = http3_qpack::qpack_decoder_decode_section(dec, tbl, 8, sec_ric2[..], sec, dec_out);
    assert(st_blk == http3_qpack::QpackStatus.Blocked);
    assert(dec.blocked_count == 1);

    var cancel_out: u8[>..] = [];
    http3_qpack::qpack_decoder_cancel_stream(dec, 8, cancel_out);
    assert(dec.blocked_count == 0);
    assert(cancel_out.len == 1);
    assert(cancel_out[0] == 0x48);
}

fn test_error_codes() {
    var dec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(dec, 1);
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(tbl, 128);
    var dec_out: u8[>..] = [];

    let cap_too_big: u8[3] = [0x3f, 0x62, 0x01];
    let st_cap = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, cap_too_big[..], dec_out);
    assert(st_cap == http3_qpack::QpackStatus.EncoderStreamError);

    let bad_dup: u8[1] = [0x00];
    let st_dup = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, bad_dup[..], dec_out);
    assert(st_dup == http3_qpack::QpackStatus.EncoderStreamError);

    var sec = http3_qpack::qpack_field_section_init(16384);
    let bad_ric: u8[2] = [0x09, 0x00];
    let st_ric = http3_qpack::qpack_decoder_decode_section(dec, tbl, 0, bad_ric[..], sec, dec_out);
    assert(st_ric == http3_qpack::QpackStatus.DecompressionFailed);

    let bad_huff_enc: u8[5] = [0x41, 0x61, 0x81, 0xff, 0x00];
    let st_huff = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, bad_huff_enc[0..4], dec_out);
    assert(st_huff == http3_qpack::QpackStatus.EncoderStreamError);
}

fn test_abs_ge_ric_evicted_zero_blocked_and_ric_wrap() {
    var dec0 = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(dec0, 0);
    var tbl0 = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(tbl0, 4096);
    var dec_out: u8[>..] = [];
    var sec = http3_qpack::qpack_field_section_init(16384);
    let sec_ric1: u8[3] = [0x02, 0x00, 0x80];
    let st_zero = http3_qpack::qpack_decoder_decode_section(dec0, tbl0, 0, sec_ric1[..], sec, dec_out);
    assert(st_zero == http3_qpack::QpackStatus.DecompressionFailed);

    var dec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(dec, 4);
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(tbl, 64);
    let set_cap: u8[2] = [0x3f, 0x21];
    let st_sc = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, set_cap[..], dec_out);
    assert(st_sc == http3_qpack::QpackStatus.Ok);

    for i in 5 {
        let ins: u8[4] = [0x41, 0x61, 0x01, 0x31];
        let st_ins = http3_qpack::qpack_decoder_feed_encoder_stream(dec, tbl, ins[..], dec_out);
        assert(st_ins == http3_qpack::QpackStatus.Ok);
    }
    assert(tbl.insert_count == 5);
    assert(tbl.dropped_count == 4);

    let sec_wrap_ok: u8[3] = [0x02, 0x00, 0x80];
    let st_ok = http3_qpack::qpack_decoder_decode_section(dec, tbl, 0, sec_wrap_ok[..], sec, dec_out);
    assert(st_ok == http3_qpack::QpackStatus.Ok);
    assert_field(sec, 0, "a", "1");

    let sec_evicted: u8[3] = [0x02, 0x00, 0x81];
    let st_ev = http3_qpack::qpack_decoder_decode_section(dec, tbl, 0, sec_evicted[..], sec, dec_out);
    assert(st_ev == http3_qpack::QpackStatus.DecompressionFailed);

    let sec_ge_ric: u8[3] = [0x01, 0x00, 0x10];
    let st_ge = http3_qpack::qpack_decoder_decode_section(dec, tbl, 0, sec_ge_ric[..], sec, dec_out);
    assert(st_ge == http3_qpack::QpackStatus.DecompressionFailed);
}

fn::main() {
    qpack_decoder_test::test_encoder_stream_1byte_chunks_and_all_4_instructions();
    qpack_decoder_test::test_all_5_field_line_representations_and_post_base();
    qpack_decoder_test::test_blocked_streams_unblock_and_cancel();
    qpack_decoder_test::test_error_codes();
    qpack_decoder_test::test_abs_ge_ric_evicted_zero_blocked_and_ric_wrap();
}
