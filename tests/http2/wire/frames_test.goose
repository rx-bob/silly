namespace http2_wire_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn fragmented_preface() {
    for length in http2_wire::HTTP2_PREFACE.len {
        let decision = http2_wire::inspect_client_preface(http2_wire::HTTP2_PREFACE[..length]);
        assert(decision.status == http2_wire::PrefaceStatus.NeedMore);
        assert(decision.matched_bytes == length);
    }
    let matched = http2_wire::inspect_client_preface(http2_wire::HTTP2_PREFACE);
    assert(matched.status == http2_wire::PrefaceStatus.Match);
    let request = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    let mismatch = http2_wire::inspect_client_preface(request);
    assert(mismatch.status == http2_wire::PrefaceStatus.Mismatch);
    assert(mismatch.matched_bytes == 0);
}

fn headers() {
    let bytes = "\x00\x00\x08\x06\x00\x00\x00\x00\x00";
    let parsed = http2_wire::parse_frame_header(bytes, http2_wire::DEFAULT_MAX_FRAME_BYTES);
    assert(parsed.error == http2_wire::FrameError.None);
    assert(parsed.header.payload_bytes == 8);
    assert(parsed.header.kind == 6);
    assert(parsed.header.stream_id == 0);
    assert(http2_wire::parse_frame_header(bytes[..8], 16384).error == http2_wire::FrameError.NeedMore);
    assert(http2_wire::parse_frame_header("\x00\x40\x01\x00\x00\x00\x00\x00\x00", 16384).error
        == http2_wire::FrameError.FrameSize);
    assert(http2_wire::parse_frame_header("\x00\x00\x00\x06\x00\x00\x00\x00\x01", 16384).error
        == http2_wire::FrameError.InvalidStream);
    var encoded: u8[9] = [0; 9];
    assert(http2_wire::encode_frame_header_bytes(encoded, parsed.header) == http2_wire::FrameError.None);
    assert(encoded == bytes);
    let large = http2_wire::FrameHeader {
        payload_bytes: 1024,
        kind: 0,
        stream_id: 257,
    };
    assert(http2_wire::encode_frame_header_bytes(encoded, large) == http2_wire::FrameError.None);
    assert(encoded == "\x00\x04\x00\x00\x00\x00\x00\x01\x01");
}

fn fragmented_and_coalesced_frames() {
    let combined = str("\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x11",
        "\x00\x00\x08\x06\x00\x00\x00\x00\x00\x61\x62\x63\x64\x65\x66\x67\x68");
    var decoder = http2_wire::FrameDecoder {
    };
    var consumed_bytes: i64 = 0;
    for index in 15 {
        let read = http2_wire::read_frame(decoder, combined[index..index + 1]);
        consumed_bytes += read.consumed_bytes;
        if index < 14 {
            assert(read.error == http2_wire::FrameError.NeedMore);
        } else {
            assert(read.error == http2_wire::FrameError.None);
            assert(read.frame.header.kind == 4);
            assert(read.frame.payload == "\x00\x03\x00\x00\x00\x11");
        }
    }
    assert(consumed_bytes == 15);
    var coalesced_decoder = http2_wire::FrameDecoder {
    };
    let settings_read = http2_wire::read_frame(coalesced_decoder, combined);
    assert(settings_read.error == http2_wire::FrameError.None);
    assert(settings_read.consumed_bytes == 15);
    assert(settings_read.frame.header.kind == 4);
    let ping = http2_wire::read_frame(coalesced_decoder, combined[settings_read.consumed_bytes..]);
    assert(ping.error == http2_wire::FrameError.None);
    assert(ping.consumed_bytes == 17);
    assert(ping.frame.header.kind == 6);
    assert(ping.frame.payload == "abcdefgh");
}

fn settings_exchange() {
    var settings = http2_wire::ConnectionSettings {
    };
    let payload = str("\x00\x03\x00\x00\x00\x11", "\x00\x04\x00\x00\x80\x00",
        "\x00\x05\x00\x00\x40\x00", "\x00\x06\x00\x00\x20\x00");
    let applied = http2_wire::apply_settings(settings, payload, 0);
    assert(applied.error == http2_wire::FrameError.None);
    assert(applied.ack_required);
    assert(settings.max_concurrent_streams == 17);
    assert(settings.initial_window_size == 32768);
    assert(settings.max_frame_size == 16384);
    assert(settings.max_header_list_size == 8192);
    assert(http2_wire::apply_settings(settings, "", 1).error == http2_wire::FrameError.ProtocolError);
    settings.local_settings_outstanding = 1;
    let acknowledged = http2_wire::apply_settings(settings, "", 1);
    assert(acknowledged.error == http2_wire::FrameError.None);
    assert(acknowledged.ack_received);
    assert(settings.local_settings_outstanding == 0);
    assert(http2_wire::apply_settings(settings, "\x00\x04\x80\x00\x00\x00", 0).error
        == http2_wire::FrameError.FlowControlError);
    assert(http2_wire::apply_settings(settings, "\x00\x05\x00\x00\x3f\xff", 0).error
        == http2_wire::FrameError.ProtocolError);
    assert(http2_wire::apply_settings(settings, "\x00\x03", 0).error == http2_wire::FrameError.FrameSize);
}

fn initial_settings_and_budgets() {
    var output: u8[>..] = [];
    var settings = http2_wire::ConnectionSettings {
    };
    var budget = http2_wire::FrameBudget {
        bytes_remaining: 21,
        frames_remaining: 1,
    };
    assert(http2_wire::append_initial_server_settings(output, settings, budget, 64)
        == http2_wire::FrameError.None);
    assert(output.len == 21);
    assert(output[..9] == "\x00\x00\x0c\x04\x00\x00\x00\x00\x00");
    assert(output[9..] == "\x00\x03\x00\x00\x00\x02\x00\x06\x00\x00\x40\x00");
    assert(budget.bytes_remaining == 0);
    assert(budget.frames_remaining == 0);
    assert(settings.local_settings_outstanding == 1);
    let result = http2_wire::apply_settings(settings, "", 1);
    assert(result.error == http2_wire::FrameError.None);
    assert(settings.local_settings_outstanding == 0);
}

fn control_frames_and_bounds() {
    var settings = http2_wire::ConnectionSettings {
    };
    let ping = http2_wire::inspect_control_frame(http2_wire::FrameHeader {
            payload_bytes: 8,
            kind: 6,
            ..
        }, "12345678", settings);
    assert(ping.error == http2_wire::FrameError.None);
    assert(ping.acknowledge_ping);
    assert(ping.ping_payload == "12345678");
    var ping_output: u8[>..] = [];
    var ping_budget = http2_wire::FrameBudget {
        bytes_remaining: 17,
        frames_remaining: 1,
    };
    assert(http2_wire::append_ping_ack(ping_output, ping.ping_payload, ping_budget, 17)
        == http2_wire::FrameError.None);
    assert(ping_output == "\x00\x00\x08\x06\x01\x00\x00\x00\x00\x31\x32\x33\x34\x35\x36\x37\x38");
    let reset = http2_wire::inspect_control_frame(http2_wire::FrameHeader {
            payload_bytes: 4,
            kind: 3,
            stream_id: 1,
            ..
        }, "\x00\x00\x00\x08", settings);
    assert(reset.reset_stream);
    assert(!reset.connection_error);
    assert(reset.reset_error_code == 8);
    let goaway = http2_wire::inspect_control_frame(http2_wire::FrameHeader {
            payload_bytes: 8,
            kind: 7,
            ..
        }, "\x00\x00\x00\x03\x00\x00\x00\x01", settings);
    assert(goaway.goaway_received);
    assert(goaway.goaway_last_stream_id == 3);
    assert(goaway.goaway_error_code == 1);
    var exhausted = http2_wire::FrameBudget {
        bytes_remaining: 8,
        frames_remaining: 1,
    };
    assert(http2_wire::spend_frame_budget(exhausted, 0) == http2_wire::FrameError.BudgetExhausted);
    assert(exhausted.frames_remaining == 1);
}

fn malformed_frames() {
    var decoder = http2_wire::FrameDecoder {
    };
    let invalid_padding = "\x00\x00\x02\x00\x08\x00\x00\x00\x01\x02\x00";
    let read = http2_wire::read_frame(decoder, invalid_padding);
    assert(read.error == http2_wire::FrameError.ProtocolError);
    var continuation = http2_wire::FrameDecoder {
    };
    let missing_end_headers = "\x00\x00\x00\x01\x00\x00\x00\x00\x01";
    assert(http2_wire::read_frame(continuation, missing_end_headers).error == http2_wire::FrameError.None);
    let wrong_continuation = "\x00\x00\x00\x09\x04\x00\x00\x00\x03";
    assert(http2_wire::read_frame(continuation, wrong_continuation).error == http2_wire::FrameError.ProtocolError);
    assert(http2_wire::parse_frame_header("\x00\x00\x01\x06\x00\x00\x00\x00\x00", 16384).error
        == http2_wire::FrameError.FrameSize);
}

fn::main() {
    http2_wire_test::fragmented_preface();
    http2_wire_test::headers();
    http2_wire_test::fragmented_and_coalesced_frames();
    http2_wire_test::settings_exchange();
    http2_wire_test::initial_settings_and_budgets();
    http2_wire_test::control_frames_and_bounds();
    http2_wire_test::malformed_frames();
    print("HTTP/2 wire frames passed");
}
