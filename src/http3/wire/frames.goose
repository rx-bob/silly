namespace http3_wire;

let STREAM_CONTROL: u64 = 0x00;
let STREAM_PUSH: u64 = 0x01;
let STREAM_QPACK_ENCODER: u64 = 0x02;
let STREAM_QPACK_DECODER: u64 = 0x03;

let FRAME_DATA: u64 = 0x00;
let FRAME_HEADERS: u64 = 0x01;
let FRAME_CANCEL_PUSH: u64 = 0x03;
let FRAME_SETTINGS: u64 = 0x04;
let FRAME_PUSH_PROMISE: u64 = 0x05;
let FRAME_GOAWAY: u64 = 0x07;
let FRAME_MAX_PUSH_ID: u64 = 0x0d;
let FRAME_PRIORITY_UPDATE_REQUEST: u64 = 0x0f0700;
let FRAME_PRIORITY_UPDATE_PUSH: u64 = 0x0f0701;

let H3_NO_ERROR: u64 = 0x0100;
let H3_GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
let H3_INTERNAL_ERROR: u64 = 0x0102;
let H3_STREAM_CREATION_ERROR: u64 = 0x0103;
let H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
let H3_FRAME_UNEXPECTED: u64 = 0x0105;
let H3_FRAME_ERROR: u64 = 0x0106;
let H3_EXCESSIVE_LOAD: u64 = 0x0107;
let H3_ID_ERROR: u64 = 0x0108;
let H3_SETTINGS_ERROR: u64 = 0x0109;
let H3_MISSING_SETTINGS: u64 = 0x010a;
let H3_REQUEST_REJECTED: u64 = 0x010b;
let H3_REQUEST_CANCELLED: u64 = 0x010c;
let H3_REQUEST_INCOMPLETE: u64 = 0x010d;
let H3_MESSAGE_ERROR: u64 = 0x010e;
let H3_CONNECT_ERROR: u64 = 0x010f;
let H3_VERSION_FALLBACK: u64 = 0x0110;

let DEFAULT_MAX_FRAME_PAYLOAD: i64 = 16384;

enum DecoderPhase {
    ReadType,
    ReadLength,
    ReadPayload,
    SkipPayload,
    Failed,
}

enum FrameDecodeStatus {
    NeedMore,
    Frame,
    Skipped,
    FrameTooLarge,
    InvalidState,
}

struct FrameHeader {
    kind: u64 = 0,
    payload_len: u64 = 0,
}

struct FrameStep {
    status: FrameDecodeStatus = FrameDecodeStatus.NeedMore,
    consumed: i64 = 0,
    header: FrameHeader = FrameHeader {
    },
    payload: u8[..16384] = [],
}

struct FrameDecoder {
    phase: DecoderPhase = DecoderPhase.ReadType,
    varint_buf: u8[8] = [0; 8],
    varint_used: i64 = 0,
    current_kind: u64 = 0,
    current_len: u64 = 0,
    remaining: u64 = 0,
    max_payload_bytes: i64 = DEFAULT_MAX_FRAME_PAYLOAD,
    payload: u8[..16384] = [],
}

fn is_grease_id(id: u64) -> bool {
    return id >= 0x21 && ((id - 0x21) % 0x1f) == 0;
}

fn is_known_frame_type(kind: u64) -> bool {
    return kind == FRAME_DATA
        || kind == FRAME_HEADERS
        || kind == FRAME_CANCEL_PUSH
        || kind == FRAME_SETTINGS
        || kind == FRAME_PUSH_PROMISE
        || kind == FRAME_GOAWAY
        || kind == FRAME_MAX_PUSH_ID
        || kind == FRAME_PRIORITY_UPDATE_REQUEST
        || kind == FRAME_PRIORITY_UPDATE_PUSH;
}

fn frame_decoder_new(max_payload_bytes: i64) -> FrameDecoder {
    var limit = max_payload_bytes;
    if limit < 0 || limit > DEFAULT_MAX_FRAME_PAYLOAD {
        limit = DEFAULT_MAX_FRAME_PAYLOAD;
    }
    return FrameDecoder {
        max_payload_bytes: limit,
        ..
    };
}

fn feed_varint_byte(dec: FrameDecoder&, byte: u8) -> VarintDecode {
    dec.varint_buf[dec.varint_used] = byte;
    dec.varint_used = dec.varint_used + 1;
    let res = decode_varint(dec.varint_buf[0..dec.varint_used]);
    if res.status == VarintStatus.Ok {
        dec.varint_used = 0;
    }
    return res;
}

fn reset_for_next_frame(dec: FrameDecoder&) {
    dec.phase = DecoderPhase.ReadType;
    dec.varint_used = 0;
    dec.current_kind = 0;
    dec.current_len = 0;
    dec.remaining = 0;
    dec.payload.clear();
}

fn finish_known_frame(dec: FrameDecoder&, consumed: i64) -> FrameStep {
    let hdr = FrameHeader {
        kind: dec.current_kind,
        payload_len: dec.current_len,
    };
    var out_payload: u8[..16384] = [];
    for b in dec.payload {
        out_payload.push(b);
    }
    reset_for_next_frame(dec);
    return FrameStep {
        status: FrameDecodeStatus.Frame,
        consumed: consumed,
        header: hdr,
        payload: out_payload,
    };
}

fn finish_skipped_frame(dec: FrameDecoder&, consumed: i64) -> FrameStep {
    let hdr = FrameHeader {
        kind: dec.current_kind,
        payload_len: dec.current_len,
    };
    reset_for_next_frame(dec);
    return FrameStep {
        status: FrameDecodeStatus.Skipped,
        consumed: consumed,
        header: hdr,
        ..
    };
}

fn step_read_length(dec: FrameDecoder&, consumed: i64) -> FrameStep {
    if !is_known_frame_type(dec.current_kind) {
        dec.remaining = dec.current_len;
        if dec.remaining == 0 {
            return finish_skipped_frame(dec, consumed);
        }
        dec.phase = DecoderPhase.SkipPayload;
        return FrameStep {
            status: FrameDecodeStatus.NeedMore,
            consumed: consumed,
            ..
        };
    }
    if dec.current_len > (dec.max_payload_bytes as u64) {
        dec.phase = DecoderPhase.Failed;
        return FrameStep {
            status: FrameDecodeStatus.FrameTooLarge,
            consumed: consumed,
            ..
        };
    }
    dec.remaining = dec.current_len;
    dec.payload.clear();
    if dec.remaining == 0 {
        return finish_known_frame(dec, consumed);
    }
    dec.phase = DecoderPhase.ReadPayload;
    return FrameStep {
        status: FrameDecodeStatus.NeedMore,
        consumed: consumed,
        ..
    };
}

fn frame_decoder_step(dec: FrameDecoder&, chunk: u8[:]) -> FrameStep {
    if dec.phase == DecoderPhase.Failed {
        return FrameStep {
            status: FrameDecodeStatus.InvalidState,
            ..
        };
    }
    var pos: i64 = 0;
    while pos < chunk.len {
        if dec.phase == DecoderPhase.ReadType {
            let res = feed_varint_byte(dec, chunk[pos]);
            pos = pos + 1;
            if res.status == VarintStatus.Ok {
                dec.current_kind = res.value;
                dec.phase = DecoderPhase.ReadLength;
            }
        } else if dec.phase == DecoderPhase.ReadLength {
            let res = feed_varint_byte(dec, chunk[pos]);
            pos = pos + 1;
            if res.status == VarintStatus.Ok {
                dec.current_len = res.value;
                let step = step_read_length(dec, pos);
                if step.status != FrameDecodeStatus.NeedMore {
                    return step;
                }
            }
        } else if dec.phase == DecoderPhase.ReadPayload {
            let avail = (chunk.len - pos) as u64;
            let take = if avail < dec.remaining {
                avail
            } else {
                dec.remaining
            };
            for i in 0..(take as i64) {
                dec.payload.push(chunk[pos + i]);
            }
            pos = pos + (take as i64);
            dec.remaining = dec.remaining - take;
            if dec.remaining == 0 {
                return finish_known_frame(dec, pos);
            }
        } else if dec.phase == DecoderPhase.SkipPayload {
            let avail = (chunk.len - pos) as u64;
            let take = if avail < dec.remaining {
                avail
            } else {
                dec.remaining
            };
            pos = pos + (take as i64);
            dec.remaining = dec.remaining - take;
            if dec.remaining == 0 {
                return finish_skipped_frame(dec, pos);
            }
        }
    }
    return FrameStep {
        status: FrameDecodeStatus.NeedMore,
        consumed: pos,
        ..
    };
}
