namespace wire_control_test;

import quill from "../../vendors/quill";
import silly from "../..";

fn test_missing_settings_first_frame() {
    var state = http3_wire::Http3ControlState {};
    let empty: u8[0] = [];
    let res = http3_wire::control_on_frame(state, http3_wire::FRAME_GOAWAY, empty[0..0]);
    assert(!res.ok);
    assert(res.error_code == http3_wire::H3_MISSING_SETTINGS);
}

fn test_second_settings_rejected() {
    var state = http3_wire::Http3ControlState {};
    let empty: u8[0] = [];
    let r1 = http3_wire::control_on_frame(state, http3_wire::FRAME_SETTINGS, empty[0..0]);
    assert(r1.ok);
    let r2 = http3_wire::control_on_frame(state, http3_wire::FRAME_SETTINGS, empty[0..0]);
    assert(!r2.ok);
    assert(r2.error_code == http3_wire::H3_FRAME_UNEXPECTED);
}

fn test_disallowed_frames_on_control() {
    var state = http3_wire::Http3ControlState {};
    let empty: u8[0] = [];
    assert(http3_wire::control_on_frame(state, http3_wire::FRAME_SETTINGS, empty[0..0]).ok);

    let bad_kinds: u64[5] = [
        http3_wire::FRAME_DATA,
        http3_wire::FRAME_HEADERS,
        http3_wire::FRAME_CANCEL_PUSH,
        http3_wire::FRAME_PUSH_PROMISE,
        http3_wire::FRAME_MAX_PUSH_ID,
    ];
    for k in bad_kinds {
        let r = http3_wire::control_on_frame(state, k, empty[0..0]);
        assert(!r.ok);
        assert(r.error_code == http3_wire::H3_FRAME_UNEXPECTED);
    }
}

fn test_unidi_stream_rules_and_critical_close() {
    var state = http3_wire::Http3ControlState {};

    assert(http3_wire::control_register_unidi_stream(state, 2, http3_wire::STREAM_CONTROL).ok);
    let dup_ctrl = http3_wire::control_register_unidi_stream(state, 6, http3_wire::STREAM_CONTROL);
    assert(!dup_ctrl.ok);
    assert(dup_ctrl.error_code == http3_wire::H3_STREAM_CREATION_ERROR);

    let push_res = http3_wire::control_register_unidi_stream(state, 10, http3_wire::STREAM_PUSH);
    assert(!push_res.ok);
    assert(push_res.error_code == http3_wire::H3_STREAM_CREATION_ERROR);

    assert(http3_wire::control_register_unidi_stream(state, 14, http3_wire::STREAM_QPACK_ENCODER).ok);
    assert(!http3_wire::control_register_unidi_stream(state, 18, http3_wire::STREAM_QPACK_ENCODER).ok);

    assert(http3_wire::control_register_unidi_stream(state, 22, http3_wire::STREAM_QPACK_DECODER).ok);
    assert(!http3_wire::control_register_unidi_stream(state, 26, http3_wire::STREAM_QPACK_DECODER).ok);

    // Non-critical stream close is ok
    assert(http3_wire::control_on_stream_close(state, 99).ok);

    // Critical stream close yields H3_CLOSED_CRITICAL_STREAM
    let close_ctrl = http3_wire::control_on_stream_close(state, 2);
    assert(!close_ctrl.ok);
    assert(close_ctrl.error_code == http3_wire::H3_CLOSED_CRITICAL_STREAM);

    let close_enc = http3_wire::control_on_stream_close(state, 14);
    assert(!close_enc.ok);
    assert(close_enc.error_code == http3_wire::H3_CLOSED_CRITICAL_STREAM);
}

fn test_goaway_validation_and_monotonicity() {
    var state = http3_wire::Http3ControlState {};
    let empty: u8[0] = [];
    assert(http3_wire::control_on_frame(state, http3_wire::FRAME_SETTINGS, empty[0..0]).ok);

    // Non-client-bidi ID (e.g. 1) -> H3_ID_ERROR
    let bad_id = http3_wire::encode_varint_bytes(1);
    let r_bad = http3_wire::control_on_frame(state, http3_wire::FRAME_GOAWAY, bad_id[0..bad_id.len]);
    assert(!r_bad.ok);
    assert(r_bad.error_code == http3_wire::H3_ID_ERROR);

    // Valid ID 8
    let id8 = http3_wire::encode_varint_bytes(8);
    assert(http3_wire::control_on_frame(state, http3_wire::FRAME_GOAWAY, id8[0..id8.len]).ok);

    // Increasing ID 12 -> H3_ID_ERROR
    let id12 = http3_wire::encode_varint_bytes(12);
    let r_inc = http3_wire::control_on_frame(state, http3_wire::FRAME_GOAWAY, id12[0..id12.len]);
    assert(!r_inc.ok);
    assert(r_inc.error_code == http3_wire::H3_ID_ERROR);

    // Non-increasing ID 4 -> ok
    let id4 = http3_wire::encode_varint_bytes(4);
    assert(http3_wire::control_on_frame(state, http3_wire::FRAME_GOAWAY, id4[0..id4.len]).ok);
}

fn test_field_section_size_guard() {
    assert(http3_wire::check_field_section_size(16384, http3_wire::DEFAULT_MAX_FIELD_SECTION_SIZE));
    assert(!http3_wire::check_field_section_size(16385, http3_wire::DEFAULT_MAX_FIELD_SECTION_SIZE));
}

fn::main() {
    wire_control_test::test_missing_settings_first_frame();
    wire_control_test::test_second_settings_rejected();
    wire_control_test::test_disallowed_frames_on_control();
    wire_control_test::test_unidi_stream_rules_and_critical_close();
    wire_control_test::test_goaway_validation_and_monotonicity();
    wire_control_test::test_field_section_size_guard();
}
