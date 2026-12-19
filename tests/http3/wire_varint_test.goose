namespace wire_varint_test;

import quill from "../../vendors/quill";
import silly from "../..";

fn test_varint_roundtrip_boundaries() {
    let values: u64[7] = [
        0,
        63,
        64,
        16383,
        16384,
        1073741823,
        4611686018427387903,
    ];
    let expected_lens: i64[7] = [1, 1, 2, 2, 4, 4, 8];

    for i in 0..7 {
        let v = values[i];
        let enc = http3_wire::encode_varint_bytes(v);
        assert(enc.len == expected_lens[i]);
        let dec = http3_wire::decode_varint(enc[0..enc.len]);
        assert(dec.status == http3_wire::VarintStatus.Ok);
        assert(dec.value == v);
        assert(dec.consumed == expected_lens[i]);
    }
}

fn test_varint_non_canonical() {
    // 2-byte encoding of 37: 0x40 0x25
    let two_byte: u8[2] = [0x40, 0x25];
    let d2 = http3_wire::decode_varint(two_byte[0..2]);
    assert(d2.status == http3_wire::VarintStatus.Ok);
    assert(d2.value == 37);
    assert(d2.consumed == 2);

    // 4-byte encoding of 37: 0x80 0x00 0x00 0x25
    let four_byte: u8[4] = [0x80, 0x00, 0x00, 0x25];
    let d4 = http3_wire::decode_varint(four_byte[0..4]);
    assert(d4.status == http3_wire::VarintStatus.Ok);
    assert(d4.value == 37);
    assert(d4.consumed == 4);
}

fn test_varint_truncated_and_overflow() {
    let empty: u8[0] = [];
    let d0 = http3_wire::decode_varint(empty[0..0]);
    assert(d0.status == http3_wire::VarintStatus.NeedMore);

    // 2-byte prefix with only 1 byte
    let trunc2: u8[1] = [0x40];
    let d2 = http3_wire::decode_varint(trunc2[0..1]);
    assert(d2.status == http3_wire::VarintStatus.NeedMore);

    // 8-byte prefix with only 7 bytes
    let trunc8: u8[7] = [0xc0, 0, 0, 0, 0, 0, 0];
    let d8 = http3_wire::decode_varint(trunc8[0..7]);
    assert(d8.status == http3_wire::VarintStatus.NeedMore);

    // Overflow (>= 2^62)
    let over = http3_wire::encode_varint_bytes(4611686018427387904);
    assert(over.len == 0);
    assert(http3_wire::varint_encoded_len(4611686018427387904) == -1);
}

fn::main() {
    wire_varint_test::test_varint_roundtrip_boundaries();
    wire_varint_test::test_varint_non_canonical();
    wire_varint_test::test_varint_truncated_and_overflow();
}
