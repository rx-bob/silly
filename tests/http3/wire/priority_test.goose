namespace wire_priority_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn send_settings(state: http3_wire::Http3ControlState&) {
    let empty: u8[0] = [];
    let res = http3_wire::control_on_frame(state, http3_wire::FRAME_SETTINGS, empty[0..0]);
    assert(res.ok);
}

fn test_parse_priority_field() {
    let p_empty = http3_wire::h3_parse_priority_field("");
    assert(p_empty.urgency == 3);
    assert(!p_empty.incremental);

    let p_u0 = http3_wire::h3_parse_priority_field("u=0");
    assert(p_u0.urgency == 0);
    assert(!p_u0.incremental);

    let p_u7_i = http3_wire::h3_parse_priority_field("u=7, i");
    assert(p_u7_i.urgency == 7);
    assert(p_u7_i.incremental);

    let p_i0_u2 = http3_wire::h3_parse_priority_field("i=?0, u=2");
    assert(p_i0_u2.urgency == 2);
    assert(!p_i0_u2.incremental);

    let p_params = http3_wire::h3_parse_priority_field("u=1;a=1, foo=bar, i");
    assert(p_params.urgency == 1);
    assert(p_params.incremental);

    let p_bad = http3_wire::h3_parse_priority_field("u=9, u=-1, i=maybe");
    assert(p_bad.urgency == 3);
    assert(!p_bad.incremental);

    let p_quoted = http3_wire::h3_parse_priority_field("foo=\"a,b\", u=5, bar=(1, 2), i");
    assert(p_quoted.urgency == 5);
    assert(p_quoted.incremental);
}

fn test_encode_decode_priority_update() {
    var buf: u8[>..] = [];
    let ok = http3_wire::h3_encode_priority_update(
        8,
        http3_wire::H3Priority {
            urgency: 1,
            incremental: true,
        },
        buf,
    );
    assert(ok);
    let dec = http3_wire::h3_decode_priority_update(buf[0..buf.len]);
    assert(dec.ok);
    assert(dec.stream_id == 8);
    assert(dec.priority.urgency == 1);
    assert(dec.priority.incremental);
}

fn test_control_priority_update_before_settings() {
    var state = http3_wire::Http3ControlState {
    };
    var buf: u8[>..] = [];
    assert(http3_wire::h3_encode_priority_update(0, http3_wire::H3Priority {
        urgency: 2,
        incremental: false,
    }, buf));
    let res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        buf[0..buf.len],
    );
    assert(!res.ok);
    assert(res.error_code == http3_wire::H3_MISSING_SETTINGS);
}

fn test_control_priority_update_valid_and_errors() {
    var state = http3_wire::Http3ControlState {
    };
    send_settings(state);

    var buf: u8[>..] = [];
    assert(http3_wire::h3_encode_priority_update(4, http3_wire::H3Priority {
        urgency: 0,
        incremental: true,
    }, buf));
    let ok_res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        buf[0..buf.len],
    );
    assert(ok_res.ok);
    assert(ok_res.has_priority_update);
    assert(ok_res.priority_stream_id == 4);
    assert(ok_res.priority.urgency == 0);
    assert(ok_res.priority.incremental);

    let bad_id: u8[3] = [0x01, 'u', '0'];
    let id_res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        bad_id[0..3],
    );
    assert(!id_res.ok);
    assert(id_res.error_code == http3_wire::H3_ID_ERROR);

    let uni_id2: u8[3] = [0x02, 'u', '0'];
    let id2_res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        uni_id2[0..3],
    );
    assert(!id2_res.ok);
    assert(id2_res.error_code == http3_wire::H3_ID_ERROR);

    let uni_id3: u8[3] = [0x03, 'u', '0'];
    let id3_res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        uni_id3[0..3],
    );
    assert(!id3_res.ok);
    assert(id3_res.error_code == http3_wire::H3_ID_ERROR);

    let push_res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_PUSH,
        buf[0..buf.len],
    );
    assert(!push_res.ok);
    assert(push_res.error_code == http3_wire::H3_ID_ERROR);

    let empty: u8[0] = [];
    let trunc_res = http3_wire::control_on_frame(
        state,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        empty[0..0],
    );
    assert(!trunc_res.ok);
    assert(trunc_res.error_code == http3_wire::H3_FRAME_ERROR);
}

fn test_frame_decoder_delivers_priority_update() {
    var wire: u8[>..] = [];
    let kind_bytes = http3_wire::encode_varint_bytes(http3_wire::FRAME_PRIORITY_UPDATE_REQUEST);
    for b in kind_bytes {
        wire.push(b);
    }
    var payload: u8[>..] = [];
    assert(http3_wire::h3_encode_priority_update(0, http3_wire::H3Priority {
        urgency: 1,
        incremental: false,
    }, payload));
    let len_bytes = http3_wire::encode_varint_bytes(payload.len as u64);
    for b in len_bytes {
        wire.push(b);
    }
    for b in payload {
        wire.push(b);
    }

    var dec = http3_wire::frame_decoder_new(16384);
    let step = http3_wire::frame_decoder_step(dec, wire[0..wire.len]);
    assert(step.status == http3_wire::FrameDecodeStatus.Frame);
    assert(step.header.kind == http3_wire::FRAME_PRIORITY_UPDATE_REQUEST);
    assert(step.consumed == wire.len);

    var state = http3_wire::Http3ControlState {
    };
    send_settings(state);
    let ctrl_res = http3_wire::control_on_frame(
        state,
        step.header.kind,
        step.payload[0..step.payload.len],
    );
    assert(ctrl_res.ok);
    assert(ctrl_res.has_priority_update);
    assert(ctrl_res.priority_stream_id == 0);
    assert(ctrl_res.priority.urgency == 1);
    assert(!ctrl_res.priority.incremental);
}

fn test_bidi_stream_rejects_priority_update() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 10, 1048576, 16384);
    let key = http3::h3_session_open_request(session, 0);
    assert(key.slot >= 0);
    var payload: u8[>..] = [];
    assert(http3_wire::h3_encode_priority_update(0, http3_wire::H3Priority {
        urgency: 1,
        incremental: false,
    }, payload));
    let res = http3::h3_session_on_bidi_frame(
        session,
        key,
        http3_wire::FRAME_PRIORITY_UPDATE_REQUEST,
        payload[0..payload.len],
        false,
    );
    assert(!res.ok);
    assert(res.error_code == http3::H3_ERR_FRAME_UNEXPECTED);
}

fn::main() {
    wire_priority_test::test_parse_priority_field();
    wire_priority_test::test_encode_decode_priority_update();
    wire_priority_test::test_control_priority_update_before_settings();
    wire_priority_test::test_control_priority_update_valid_and_errors();
    wire_priority_test::test_frame_decoder_delivers_priority_update();
    wire_priority_test::test_bidi_stream_rejects_priority_update();
}
