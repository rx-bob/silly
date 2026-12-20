namespace qpack_encoder_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn add_hdr(sec: http3_qpack::QpackFieldSection&, name: u8[:], val: u8[:]) {
    let noff = sec.buf.len;
    for b in name {
        sec.buf.push(b);
    }
    let voff = sec.buf.len;
    for b in val {
        sec.buf.push(b);
    }
    sec.fields.push(http3_qpack::QpackFieldSpan {
        name_off: noff,
        name_len: name.len,
        value_off: voff,
        value_len: val.len,
    });
}

fn assert_field(sec: http3_qpack::QpackFieldSection&, idx: i64, name: u8[:], val: u8[:]) {
    assert(idx < sec.fields.len);
    let f = sec.fields[idx];
    assert(sec.buf[f.name_off..f.name_off + f.name_len] == name);
    assert(sec.buf[f.value_off..f.value_off + f.value_len] == val);
}

fn make_roundtrip_headers() -> http3_qpack::QpackFieldSection {
    var hdrs = http3_qpack::qpack_field_section_init(16384);
    add_hdr(hdrs, "x-silly-server", "h3-qpack-v1");
    add_hdr(hdrs, "content-type", "application/json");
    add_hdr(hdrs, "cache-control", "max-age=3600");
    return hdrs;
}

fn test_encoder_decoder_roundtrip_10_responses() {
    var enc = http3_qpack::QpackEncoder {
        ..
    };
    var enc_tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_encoder_init(enc, enc_tbl, 4096);
    var dec = http3_qpack::QpackDecoder {
        ..
    };
    var dec_tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_decoder_init(dec, 16);
    http3_qpack::qpack_table_init(dec_tbl, 4096);
    var enc_instr: u8[>..] = [];
    http3_qpack::qpack_encoder_apply_peer_settings(enc, enc_tbl, 4096, 16, enc_instr);
    assert(enc_instr.len > 0);
    var hdrs = make_roundtrip_headers();

    var first_len: i64 = 0;
    for r in 10 {
        var sec_bytes: u8[>..] = [];
        let st = http3_qpack::qpack_encoder_encode_response(
            enc, enc_tbl, http3_qpack::QpackResponseMeta {
                stream_id: r * 4,
                status: 200
            }, hdrs, enc_instr, sec_bytes
        );
        assert(st == http3_qpack::QpackStatus.Ok);
        if r == 0 {
            first_len = sec_bytes.len;
        } else {
            assert(sec_bytes.len <= first_len);
        }

        var dec_ack: u8[>..] = [];
        if enc_instr.len > 0 {
            let dst = http3_qpack::qpack_decoder_feed_encoder_stream(
                dec, dec_tbl, enc_instr[0..enc_instr.len], dec_ack
            );
            assert(dst == http3_qpack::QpackStatus.Ok);
            enc_instr = [];
        }

        var out_sec = http3_qpack::qpack_field_section_init(16384);
        let st2 = http3_qpack::qpack_decoder_decode_section(
            dec, dec_tbl, r * 4, sec_bytes[0..sec_bytes.len], out_sec, dec_ack
        );
        assert(st2 == http3_qpack::QpackStatus.Ok);
        assert_field(out_sec, 0, ":status", "200");
        assert_field(out_sec, 1, "x-silly-server", "h3-qpack-v1");
        assert_field(out_sec, 2, "content-type", "application/json");
        assert_field(out_sec, 3, "cache-control", "max-age=3600");

        if dec_ack.len > 0 {
            let est = http3_qpack::qpack_encoder_feed_decoder_stream(
                enc, enc_tbl, dec_ack[0..dec_ack.len]
            );
            assert(est == http3_qpack::QpackStatus.Ok);
        }
    }
    assert(enc_tbl.insert_count == 2);
}

fn test_eviction_protection_and_ack() {
    var enc = http3_qpack::QpackEncoder {
        ..
    };
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_encoder_init(enc, tbl, 64);

    var enc_instr: u8[>..] = [];
    http3_qpack::qpack_encoder_apply_peer_settings(enc, tbl, 64, 4, enc_instr);

    var h0 = http3_qpack::qpack_field_section_init(4096);
    add_hdr(h0, "x-k1", "val12345678901234567890");
    var sec0: u8[>..] = [];
    let m0 = http3_qpack::QpackResponseMeta {
        stream_id: 0,
        status: 200,
    };
    let st0 = http3_qpack::qpack_encoder_encode_response(enc, tbl, m0, h0, enc_instr, sec0);
    assert(st0 == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 1);
    assert(tbl.entries[0].ref_count == 1);

    var h1 = http3_qpack::qpack_field_section_init(4096);
    add_hdr(h1, "x-k2", "val12345678901234567890");
    var sec1: u8[>..] = [];
    let m1 = http3_qpack::QpackResponseMeta {
        stream_id: 4,
        status: 200,
    };
    let st1 = http3_qpack::qpack_encoder_encode_response(enc, tbl, m1, h1, enc_instr, sec1);
    assert(st1 == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 1);
    assert(tbl.dropped_count == 0);

    var ack0: u8[1] = [0x80];
    let st_ack = http3_qpack::qpack_encoder_feed_decoder_stream(enc, tbl, ack0[0..1]);
    assert(st_ack == http3_qpack::QpackStatus.Ok);
    assert(tbl.entries[0].ref_count == 0);

    var sec2: u8[>..] = [];
    let m2 = http3_qpack::QpackResponseMeta {
        stream_id: 8,
        status: 200,
    };
    let st2 = http3_qpack::qpack_encoder_encode_response(enc, tbl, m2, h1, enc_instr, sec2);
    assert(st2 == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 2);
    assert(tbl.dropped_count == 1);
}

fn test_decoder_stream_errors() {
    var enc = http3_qpack::QpackEncoder {
        ..
    };
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_encoder_init(enc, tbl, 4096);

    var bad_ack: u8[1] = [0x84];
    let st_bad = http3_qpack::qpack_encoder_feed_decoder_stream(enc, tbl, bad_ack[0..1]);
    assert(st_bad == http3_qpack::QpackStatus.DecoderStreamError);

    var zero_inc: u8[1] = [0x00];
    let st_zero = http3_qpack::qpack_encoder_feed_decoder_stream(enc, tbl, zero_inc[0..1]);
    assert(st_zero == http3_qpack::QpackStatus.DecoderStreamError);

    var over_inc: u8[1] = [0x01];
    let st_over = http3_qpack::qpack_encoder_feed_decoder_stream(enc, tbl, over_inc[0..1]);
    assert(st_over == http3_qpack::QpackStatus.DecoderStreamError);
}

fn test_zero_capacity_fast_path() {
    var enc = http3_qpack::QpackEncoder {
        ..
    };
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_encoder_init(enc, tbl, 0);

    var enc_instr: u8[>..] = [];
    http3_qpack::qpack_encoder_apply_peer_settings(enc, tbl, 4096, 16, enc_instr);
    assert(enc_instr.len == 0);

    var hdrs = http3_qpack::qpack_field_section_init(4096);
    add_hdr(hdrs, "x-custom", "val");
    var sec: u8[>..] = [];
    let mz = http3_qpack::QpackResponseMeta {
        stream_id: 0,
        status: 200,
    };
    let st_z = http3_qpack::qpack_encoder_encode_response(enc, tbl, mz, hdrs, enc_instr, sec);
    assert(st_z == http3_qpack::QpackStatus.Ok);
    assert(enc_instr.len == 0);
    assert(tbl.bytes.len == 0);
    assert(sec.len >= 2);
    assert(sec[0] == 0x00);
    assert(sec[1] == 0x00);
}

fn test_peer_max_blocked_streams_cap() {
    var enc = http3_qpack::QpackEncoder {
        ..
    };
    var tbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_encoder_init(enc, tbl, 4096);

    var enc_instr: u8[>..] = [];
    http3_qpack::qpack_encoder_apply_peer_settings(enc, tbl, 4096, 1, enc_instr);

    var h0 = http3_qpack::qpack_field_section_init(4096);
    add_hdr(h0, "x-blk-1", "v1");
    var sec0: u8[>..] = [];
    let m0 = http3_qpack::QpackResponseMeta {
        stream_id: 0,
        status: 200,
    };
    let st0 = http3_qpack::qpack_encoder_encode_response(enc, tbl, m0, h0, enc_instr, sec0);
    assert(st0 == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 1);
    assert(enc.blocked_streams_used == 1);

    var h1 = http3_qpack::qpack_field_section_init(4096);
    add_hdr(h1, "x-blk-2", "v2");
    var sec1: u8[>..] = [];
    let m1 = http3_qpack::QpackResponseMeta {
        stream_id: 4,
        status: 200,
    };
    let st1 = http3_qpack::qpack_encoder_encode_response(enc, tbl, m1, h1, enc_instr, sec1);
    assert(st1 == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 1);
    assert(enc.blocked_streams_used == 1);

    var inc1: u8[1] = [0x01];
    let st_inc = http3_qpack::qpack_encoder_feed_decoder_stream(enc, tbl, inc1[0..1]);
    assert(st_inc == http3_qpack::QpackStatus.Ok);
    assert(enc.known_received_count == 1);
    assert(enc.blocked_streams_used == 0);

    var sec2: u8[>..] = [];
    let m2 = http3_qpack::QpackResponseMeta {
        stream_id: 8,
        status: 200,
    };
    let st2 = http3_qpack::qpack_encoder_encode_response(enc, tbl, m2, h1, enc_instr, sec2);
    assert(st2 == http3_qpack::QpackStatus.Ok);
    assert(tbl.insert_count == 2);
    assert(enc.blocked_streams_used == 1);
}

fn::main() {
    qpack_encoder_test::test_encoder_decoder_roundtrip_10_responses();
    qpack_encoder_test::test_eviction_protection_and_ack();
    qpack_encoder_test::test_decoder_stream_errors();
    qpack_encoder_test::test_zero_capacity_fast_path();
    qpack_encoder_test::test_peer_max_blocked_streams_cap();
}
