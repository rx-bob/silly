namespace wire_settings_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn append_varint(buf: u8[..128]&, value: u64) {
    let enc = http3_wire::encode_varint_bytes(value);
    assert(enc.len > 0);
    for b in enc {
        buf.push(b);
    }
}

fn test_encode_decode_local_settings() {
    let frame = http3_wire::encode_local_settings(16384);
    assert(frame.len > 2);
    var dec = http3_wire::frame_decoder_new(16384);
    let step = http3_wire::frame_decoder_step(dec, frame[0..frame.len]);
    assert(step.status == http3_wire::FrameDecodeStatus.Frame);
    assert(step.header.kind == http3_wire::FRAME_SETTINGS);

    let res = http3_wire::decode_settings_payload(step.payload[0..step.payload.len]);
    assert(res.ok);
    assert(res.error_code == http3_wire::H3_NO_ERROR);
    assert(res.settings.qpack_max_table_capacity == 0);
    assert(res.settings.max_field_section_size == 16384);
    assert(res.settings.qpack_blocked_streams == 0);
}

fn test_reject_forbidden_h2_settings() {
    let forbidden: u64[4] = [0x02, 0x03, 0x04, 0x05];
    for id in forbidden {
        var payload: u8[..128] = [];
        append_varint(payload, id);
        append_varint(payload, 1);
        let res = http3_wire::decode_settings_payload(payload[0..payload.len]);
        assert(!res.ok);
        assert(res.error_code == http3_wire::H3_SETTINGS_ERROR);
    }
}

fn test_reject_duplicate_setting_id() {
    var payload: u8[..128] = [];
    append_varint(payload, http3_wire::SETTING_MAX_FIELD_SECTION_SIZE);
    append_varint(payload, 8192);
    append_varint(payload, http3_wire::SETTING_MAX_FIELD_SECTION_SIZE);
    append_varint(payload, 16384);

    let res = http3_wire::decode_settings_payload(payload[0..payload.len]);
    assert(!res.ok);
    assert(res.error_code == http3_wire::H3_SETTINGS_ERROR);
}

fn test_ignore_unknown_and_grease_settings() {
    var payload: u8[..128] = [];
    append_varint(payload, 0x40);
    append_varint(payload, 123);
    append_varint(payload, http3_wire::SETTING_MAX_FIELD_SECTION_SIZE);
    append_varint(payload, 32768);
    append_varint(payload, 0x9999);
    append_varint(payload, 1);

    let res = http3_wire::decode_settings_payload(payload[0..payload.len]);
    assert(res.ok);
    assert(res.settings.max_field_section_size == 32768);
}

fn test_encode_decode_local_settings_full() {
    let f1 = http3_wire::encode_local_settings_full(16384, 4096, 16);
    var dec1 = http3_wire::frame_decoder_new(16384);
    let step1 = http3_wire::frame_decoder_step(dec1, f1[0..f1.len]);
    assert(step1.status == http3_wire::FrameDecodeStatus.Frame);
    assert(step1.header.kind == http3_wire::FRAME_SETTINGS);
    let res1 = http3_wire::decode_settings_payload(step1.payload[0..step1.payload.len]);
    assert(res1.ok);
    assert(res1.settings.qpack_max_table_capacity == 4096);
    assert(res1.settings.max_field_section_size == 16384);
    assert(res1.settings.qpack_blocked_streams == 16);

    let f0 = http3_wire::encode_local_settings_full(16384, 0, 0);
    var dec0 = http3_wire::frame_decoder_new(16384);
    let step0 = http3_wire::frame_decoder_step(dec0, f0[0..f0.len]);
    assert(step0.status == http3_wire::FrameDecodeStatus.Frame);
    let res0 = http3_wire::decode_settings_payload(step0.payload[0..step0.payload.len]);
    assert(res0.ok);
    assert(res0.settings.qpack_max_table_capacity == 0);
    assert(res0.settings.max_field_section_size == 16384);
    assert(res0.settings.qpack_blocked_streams == 0);
}

fn::main() {
    wire_settings_test::test_encode_decode_local_settings();
    wire_settings_test::test_encode_decode_local_settings_full();
    wire_settings_test::test_reject_forbidden_h2_settings();
    wire_settings_test::test_reject_duplicate_setting_id();
    wire_settings_test::test_ignore_unknown_and_grease_settings();
}
