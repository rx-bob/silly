namespace qpack_static_test;

import quill from "../../vendors/quill";
import silly from "../..";

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn test_static_table_all_99() {
    assert(http3_qpack::static_table_len() == 99);
    var entry = http3_qpack::QpackStaticEntry { name: "", value: "" };
    var i: i64 = 0;
    while i < 99 {
        assert(http3_qpack::static_table_get(i, entry));
        assert(entry.name.len > 0);
        i += 1;
    }
    assert(!http3_qpack::static_table_get(-1, entry));
    assert(!http3_qpack::static_table_get(99, entry));
    assert(http3_qpack::static_table_get(17, entry));
    assert(bytes_eq(entry.name, ":method") && bytes_eq(entry.value, "GET"));
    assert(http3_qpack::static_table_get(25, entry));
    assert(bytes_eq(entry.name, ":status") && bytes_eq(entry.value, "200"));
    assert(http3_qpack::static_table_get(83, entry));
    assert(bytes_eq(entry.name, "alt-svc") && bytes_eq(entry.value, "clear"));
}

fn test_round_trip_encode_decode() {
    var encoded: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(encoded);
    http3_qpack::encode_qpack_indexed_static(17, encoded); // :method: GET
    http3_qpack::encode_qpack_indexed_static(23, encoded); // :scheme: https
    http3_qpack::encode_qpack_literal_name_ref_static(0, "example.com", encoded); // :authority
    http3_qpack::encode_qpack_literal("x-custom", "val123", encoded);

    var sec = http3_qpack::qpack_field_section_init(http3_qpack::DEFAULT_MAX_FIELD_SECTION_SIZE);
    let st = http3_qpack::decode_qpack_field_section(encoded[..], http3_qpack::DEFAULT_MAX_FIELD_SECTION_SIZE, sec);
    assert(st == http3_qpack::QpackStatus.Ok);
    assert(sec.fields.len == 4);

    let f0 = sec.fields[0];
    assert(bytes_eq(sec.buf[f0.name_off..f0.name_off + f0.name_len], ":method"));
    assert(bytes_eq(sec.buf[f0.value_off..f0.value_off + f0.value_len], "GET"));

    let f2 = sec.fields[2];
    assert(bytes_eq(sec.buf[f2.name_off..f2.name_off + f2.name_len], ":authority"));
    assert(bytes_eq(sec.buf[f2.value_off..f2.value_off + f2.value_len], "example.com"));

    let f3 = sec.fields[3];
    assert(bytes_eq(sec.buf[f3.name_off..f3.name_off + f3.name_len], "x-custom"));
    assert(bytes_eq(sec.buf[f3.value_off..f3.value_off + f3.value_len], "val123"));
}

fn test_huffman_decode_and_invalid_eos() {
    // Prefix 0x00 0x00, Literal with Name Ref static 0 (:authority), H=1 len=12: www.example.com
    let valid: u8[17] = [
        0x00, 0x00,
        0x50,
        0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        0xc0 + 17, // dummy? no, just 16 bytes
    ];
    var sec = http3_qpack::qpack_field_section_init(16384);
    let st = http3_qpack::decode_qpack_field_section(valid[0..16], 16384, sec);
    assert(st == http3_qpack::QpackStatus.Ok);
    let f0 = sec.fields[0];
    assert(bytes_eq(sec.buf[f0.value_off..f0.value_off + f0.value_len], "www.example.com"));

    // Invalid Huffman padding (0x00 instead of 0xff at end)
    let bad_huff: u8[5] = [0x00, 0x00, 0x50, 0x81, 0x00];
    let st_bad = http3_qpack::decode_qpack_field_section(bad_huff[..], 16384, sec);
    assert(st_bad == http3_qpack::QpackStatus.DecompressionFailed);
}

fn test_rejections_and_field_section_limit() {
    var sec = http3_qpack::qpack_field_section_init(16384);

    // Non-zero Required Insert Count
    let ric_nz: u8[2] = [0x01, 0x00];
    assert(http3_qpack::decode_qpack_field_section(ric_nz[..], 16384, sec) == http3_qpack::QpackStatus.DecompressionFailed);

    // Non-zero Delta Base / Sign bit
    let db_nz: u8[2] = [0x00, 0x01];
    assert(http3_qpack::decode_qpack_field_section(db_nz[..], 16384, sec) == http3_qpack::QpackStatus.DecompressionFailed);

    // Dynamic Indexed Field Line (T=0)
    let dyn_idx: u8[3] = [0x00, 0x00, 0x80];
    assert(http3_qpack::decode_qpack_field_section(dyn_idx[..], 16384, sec) == http3_qpack::QpackStatus.DecompressionFailed);

    // Dynamic Literal Name Ref (T=0)
    let dyn_ref: u8[5] = [0x00, 0x00, 0x40, 0x01, 0x61];
    assert(http3_qpack::decode_qpack_field_section(dyn_ref[..], 16384, sec) == http3_qpack::QpackStatus.DecompressionFailed);

    // Post-base Indexed
    let pb_idx: u8[3] = [0x00, 0x00, 0x10];
    assert(http3_qpack::decode_qpack_field_section(pb_idx[..], 16384, sec) == http3_qpack::QpackStatus.DecompressionFailed);

    // Post-base Literal
    let pb_lit: u8[5] = [0x00, 0x00, 0x00, 0x01, 0x61];
    assert(http3_qpack::decode_qpack_field_section(pb_lit[..], 16384, sec) == http3_qpack::QpackStatus.DecompressionFailed);

    // Field-section size limit: ":method" (7) + "GET" (3) + 32 = 42 > max_size 40
    let small: u8[3] = [0x00, 0x00, 0xc0 + 17];
    assert(http3_qpack::decode_qpack_field_section(small[..], 40, sec) == http3_qpack::QpackStatus.FieldSectionTooLarge);
}

fn::main() {
    qpack_static_test::test_static_table_all_99();
    qpack_static_test::test_round_trip_encode_decode();
    qpack_static_test::test_huffman_decode_and_invalid_eos();
    qpack_static_test::test_rejections_and_field_section_limit();
}
