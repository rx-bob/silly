namespace http3_control_subject;

import observations from "../../observations";
import silly from "../../../../";

import std;

struct ControlProjection {
    has_control_stream: bool,
    settings_received: bool,
    duplicate_control_stream_rejected: bool,
    push_rejected: bool,
    duplicate_settings_rejected: bool,
    missing_settings_rejected: bool,
    h2_setting_rejected: bool,
    non_canonical_varint_rejected: bool,
    grease_skipped: bool,
    qpack_dynamic_rejected: bool,
    field_section_ok: bool,
    last_error: i64,
}

fn snapshot(p: ControlProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"has_control_stream\":", p.has_control_stream,
        ",\"settings_received\":", p.settings_received,
        ",\"duplicate_control_stream_rejected\":", p.duplicate_control_stream_rejected,
        ",\"push_rejected\":", p.push_rejected,
        ",\"duplicate_settings_rejected\":", p.duplicate_settings_rejected,
        ",\"missing_settings_rejected\":", p.missing_settings_rejected,
        ",\"h2_setting_rejected\":", p.h2_setting_rejected,
        ",\"non_canonical_varint_rejected\":", p.non_canonical_varint_rejected,
        ",\"grease_skipped\":", p.grease_skipped,
        ",\"qpack_dynamic_rejected\":", p.qpack_dynamic_rejected,
        ",\"field_section_ok\":", p.field_section_ok,
        ",\"last_error\":", p.last_error, "}}",
    );
}

fn trace_control_and_settings(output: u8[>..]&, p: ControlProjection&) {
    var st = http3_wire::Http3ControlState {
    };
    let reg = http3_wire::control_register_unidi_stream(st, 2, 0);
    assert(reg.ok);
    p.has_control_stream = st.has_peer_control_stream;
    p.last_error = 0;
    format(output, "open_control\t{\"name\":\"open_control\",\"args\":[]}\t", snapshot(p), "\n");

    let dup_ctrl = http3_wire::control_register_unidi_stream(st, 6, 0);
    assert(!dup_ctrl.ok);
    p.duplicate_control_stream_rejected = !dup_ctrl.ok;
    p.last_error = dup_ctrl.error_code as i64;
    format(
        output,
        "recv_duplicate_control_stream\t{\"name\":\"recv_duplicate_control_stream\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );

    let push_res = http3_wire::control_register_unidi_stream(st, 10, 1);
    assert(!push_res.ok);
    p.push_rejected = !push_res.ok;
    p.last_error = push_res.error_code as i64;
    format(output, "recv_push\t{\"name\":\"recv_push\",\"args\":[]}\t", snapshot(p), "\n");

    let local_settings: u8[2] = [0x06, 0x00];
    let r1 = http3_wire::control_on_frame(st, 4, local_settings[0..2]);
    assert(r1.ok);
    p.settings_received = st.settings_received;
    p.last_error = 0;
    format(output, "recv_settings\t{\"name\":\"recv_settings\",\"args\":[]}\t", snapshot(p), "\n");

    let r2 = http3_wire::control_on_frame(st, 4, local_settings[0..2]);
    assert(!r2.ok);
    p.duplicate_settings_rejected = !r2.ok;
    p.last_error = r2.error_code as i64;
    format(output, "recv_duplicate_settings\t{\"name\":\"recv_duplicate_settings\",\"args\":[]}\t", snapshot(p), "\n");
}

fn trace_frames_and_qpack(output: u8[>..]&, p: ControlProjection&) {
    var fresh = http3_wire::Http3ControlState {
    };
    let _ = http3_wire::control_register_unidi_stream(fresh, 2, 0);
    let goaway_payload: u8[1] = [0x00];
    let r3 = http3_wire::control_on_frame(fresh, 7, goaway_payload[0..1]);
    assert(!r3.ok);
    p.missing_settings_rejected = !r3.ok;
    p.last_error = r3.error_code as i64;
    format(
        output,
        "recv_frame_before_settings\t{\"name\":\"recv_frame_before_settings\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );

    let h2_payload: u8[2] = [0x02, 0x00];
    let r4 = http3_wire::decode_settings_payload(h2_payload[0..2]);
    assert(!r4.ok);
    p.h2_setting_rejected = !r4.ok;
    p.last_error = r4.error_code as i64;
    format(output, "recv_h2_setting\t{\"name\":\"recv_h2_setting\",\"args\":[]}\t", snapshot(p), "\n");

    let non_canon: u8[1] = [0x40];
    let r5 = http3_wire::decode_varint(non_canon[0..1]);
    assert(r5.status != http3_wire::VarintStatus.Ok);
    p.non_canonical_varint_rejected = r5.status != http3_wire::VarintStatus.Ok;
    p.last_error = 262;
    format(
        output,
        "recv_non_canonical_varint\t{\"name\":\"recv_non_canonical_varint\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );

    var dec = http3_wire::frame_decoder_new(4096);
    let grease_bytes: u8[2] = [0x21, 0x00];
    let r6 = http3_wire::frame_decoder_step(dec, grease_bytes[0..2]);
    assert(r6.status == http3_wire::FrameDecodeStatus.Skipped);
    p.grease_skipped = r6.status == http3_wire::FrameDecodeStatus.Skipped;
    p.last_error = 0;
    format(output, "recv_grease_frame\t{\"name\":\"recv_grease_frame\",\"args\":[]}\t", snapshot(p), "\n");

    let dyn_qpack: u8[2] = [0x01, 0x00];
    var qsec = http3_qpack::qpack_field_section_init(16384);
    let qstatus = http3_qpack::decode_qpack_field_section(dyn_qpack[0..2], 16384, qsec);
    assert(qstatus == http3_qpack::QpackStatus.DecompressionFailed);
    p.qpack_dynamic_rejected = qstatus == http3_qpack::QpackStatus.DecompressionFailed;
    p.last_error = 512;
    format(output, "recv_qpack_dynamic_ref\t{\"name\":\"recv_qpack_dynamic_ref\",\"args\":[]}\t", snapshot(p), "\n");

    let fs_ok = http3_wire::check_field_section_size(20000, 16384);
    assert(!fs_ok);
    p.field_section_ok = fs_ok;
    p.last_error = if fs_ok {
        0
    } else {
        268
    };
    format(output, "recv_field_section\t{\"name\":\"recv_field_section\",\"args\":[false]}\t", snapshot(p), "\n");
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    var p = ControlProjection {
        has_control_stream: false,
        settings_received: false,
        duplicate_control_stream_rejected: false,
        push_rejected: false,
        duplicate_settings_rejected: false,
        missing_settings_rejected: false,
        h2_setting_rejected: false,
        non_canonical_varint_rejected: false,
        grease_skipped: false,
        qpack_dynamic_rejected: false,
        field_section_ok: true,
        last_error: 0,
    };
    format(output, "init\t[]\t", snapshot(p), "\n");
    trace_control_and_settings(output, p);
    trace_frames_and_qpack(output, p);
    return output;
}
