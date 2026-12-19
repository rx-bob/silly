namespace wire_frames_test;

import quill from "../../vendors/quill";
import silly from "../..";

fn push_frame(buf: u8[..256]&, kind: u64, payload: u8[:]) {
    let k = http3_wire::encode_varint_bytes(kind);
    assert(k.len > 0);
    for b in k {
        buf.push(b);
    }
    let l = http3_wire::encode_varint_bytes(payload.len as u64);
    assert(l.len > 0);
    for b in l {
        buf.push(b);
    }
    for b in payload {
        buf.push(b);
    }
}

fn test_split_chunk_known_frames() {
    var stream: u8[..256] = [];
    let data_payload: u8[5] = [104, 101, 108, 108, 111]; // "hello"
    let settings_payload: u8[2] = [0x06, 0x40];
    let goaway_payload: u8[1] = [0x04];

    push_frame(stream, http3_wire::FRAME_DATA, data_payload[0..5]);
    push_frame(stream, http3_wire::FRAME_SETTINGS, settings_payload[0..2]);
    push_frame(stream, http3_wire::FRAME_GOAWAY, goaway_payload[0..1]);

    // Whole-buffer decode
    var dec_whole = http3_wire::frame_decoder_new(16384);
    var pos: i64 = 0;
    var kinds_whole: u64[..8] = [];
    while pos < stream.len {
        let step = http3_wire::frame_decoder_step(dec_whole, stream[pos..stream.len]);
        pos = pos + step.consumed;
        if step.status == http3_wire::FrameDecodeStatus.Frame {
            kinds_whole.push(step.header.kind);
        }
    }
    assert(kinds_whole.len == 3);
    assert(kinds_whole[0] == http3_wire::FRAME_DATA);
    assert(kinds_whole[1] == http3_wire::FRAME_SETTINGS);
    assert(kinds_whole[2] == http3_wire::FRAME_GOAWAY);

    // 1-byte-at-a-time decode
    var dec_byte = http3_wire::frame_decoder_new(16384);
    var kinds_byte: u64[..8] = [];
    for i in 0..stream.len {
        let step = http3_wire::frame_decoder_step(dec_byte, stream[i..(i + 1)]);
        assert(step.consumed == 1);
        if step.status == http3_wire::FrameDecodeStatus.Frame {
            kinds_byte.push(step.header.kind);
            if step.header.kind == http3_wire::FRAME_DATA {
                assert(step.payload.len == 5);
                assert(step.payload[0] == 104);
                assert(step.payload[4] == 111);
            }
        }
    }
    assert(kinds_byte.len == 3);
    assert(kinds_byte[0] == kinds_whole[0]);
    assert(kinds_byte[1] == kinds_whole[1]);
    assert(kinds_byte[2] == kinds_whole[2]);
}

fn test_large_grease_skip_o1_memory() {
    assert(http3_wire::is_grease_id(0x21));
    assert(http3_wire::is_grease_id(0x40));
    assert(!http3_wire::is_grease_id(0x00));

    var dec = http3_wire::frame_decoder_new(64);
    // GREASE frame 0x21 with 20000-byte payload (larger than max_payload_bytes=64)
    var header_buf: u8[..16] = [];
    let k = http3_wire::encode_varint_bytes(0x21);
    for b in k {
        header_buf.push(b);
    }
    let l = http3_wire::encode_varint_bytes(20000);
    for b in l {
        header_buf.push(b);
    }

    let s1 = http3_wire::frame_decoder_step(dec, header_buf[0..header_buf.len]);
    assert(s1.status == http3_wire::FrameDecodeStatus.NeedMore);
    assert(s1.consumed == header_buf.len);

    // Feed 20000 bytes in 1000-byte chunks
    var chunk: u8[1000] = [0xaa; 1000];
    var skipped_count: i64 = 0;
    for _ in 0..20 {
        let s = http3_wire::frame_decoder_step(dec, chunk[0..1000]);
        assert(s.consumed == 1000);
        if s.status == http3_wire::FrameDecodeStatus.Skipped {
            skipped_count = skipped_count + 1;
        }
    }
    assert(skipped_count == 1);
}

fn::main() {
    wire_frames_test::test_split_chunk_known_frames();
    wire_frames_test::test_large_grease_skip_o1_memory();
}
