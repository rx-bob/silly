namespace http2_wire;

let DEFAULT_MAX_FRAME_BYTES = 16384;
let FRAME_HEADER_BYTES = 9;
let HTTP2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

enum FrameError {
    None,
    NeedMore,
    InvalidHeader,
    FrameSize,
    InvalidStream,
    InvalidFlags,
    InvalidPayload,
    ProtocolError,
    FlowControlError,
    OutputLimit,
    BudgetExhausted,
}

enum PrefaceStatus {
    NeedMore,
    Match,
    Mismatch,
}

struct FrameHeader {
    payload_bytes: i64 = 0,
    kind: u8 = 0,
    flags: u8 = 0,
    stream_id: i64 = 0,
}

struct FrameParse {
    error: FrameError = FrameError.NeedMore,
    header: FrameHeader,
}

struct FrameView {
    header: FrameHeader,
    payload: const u8[:] = "",
}

struct FrameRead {
    error: FrameError = FrameError.NeedMore,
    consumed_bytes: i64 = 0,
    frame: FrameView,
}

struct FrameDecoder {
    header_bytes: u8[9] = [0; 9],
    header_used: i64 = 0,
    current: FrameHeader = FrameHeader {
    },
    payload: u8[..16384] = [],
    payload_used: i64 = 0,
    failed: bool = false,
    continuation_stream_id: i64 = 0,
}

struct PrefaceDecision {
    status: PrefaceStatus = PrefaceStatus.NeedMore,
    matched_bytes: i64 = 0,
}

fn inspect_client_preface(input: u8[:]) -> PrefaceDecision {
    var compared_bytes = input.len;
    if compared_bytes > HTTP2_PREFACE.len {
        compared_bytes = HTTP2_PREFACE.len;
    }
    for index in compared_bytes {
        if input[index] != HTTP2_PREFACE[index] {
            return PrefaceDecision {
                status: PrefaceStatus.Mismatch,
                matched_bytes: index,
            };
        }
    }
    if input.len < HTTP2_PREFACE.len {
        return PrefaceDecision {
            status: PrefaceStatus.NeedMore,
            matched_bytes: compared_bytes,
        };
    }
    return PrefaceDecision {
        status: PrefaceStatus.Match,
        matched_bytes: HTTP2_PREFACE.len,
    };
}

fn parse_frame_header(input: u8[:], maximum_payload_bytes: i64) -> FrameParse {
    if maximum_payload_bytes < 0 {
        return FrameParse {
            error: FrameError.InvalidHeader,
            ..
        };
    }
    if input.len < FRAME_HEADER_BYTES {
        return FrameParse {
            ..
        };
    }
    let payload_bytes = (input[0] as i64 << 16) | (input[1] as i64 << 8) | input[2];
    if payload_bytes > maximum_payload_bytes {
        return FrameParse {
            error: FrameError.FrameSize,
            ..
        };
    }
    let stream_id = ((input[5] & 127) as i64 << 24)
        | (input[6] as i64 << 16)
        | (input[7] as i64 << 8)
        | input[8];
    let header = FrameHeader {
        payload_bytes: payload_bytes,
        kind: input[3],
        flags: input[4],
        stream_id: stream_id,
    };
    let validation = validate_frame_header(header);
    if validation != FrameError.None {
        return FrameParse {
            error: validation,
            ..
        };
    }
    return FrameParse {
        error: FrameError.None,
        header: header,
    };
}

fn validate_frame_header(header: FrameHeader) -> FrameError {
    if header.payload_bytes < 0 || header.payload_bytes > 16777215 {
        return FrameError.FrameSize;
    }
    if header.stream_id < 0 || header.stream_id > 2147483647 {
        return FrameError.InvalidStream;
    }
    if frame_stream_zero(header.kind) && header.stream_id != 0 {
        return FrameError.InvalidStream;
    }
    if frame_stream_nonzero(header.kind) && header.stream_id == 0 {
        return FrameError.InvalidStream;
    }
    if header.kind == 4 && header.payload_bytes % 6 != 0 {
        return FrameError.FrameSize;
    }
    if header.kind == 6 && header.payload_bytes != 8 {
        return FrameError.FrameSize;
    }
    if header.kind == 7 && header.payload_bytes < 8 {
        return FrameError.FrameSize;
    }
    if header.kind == 3 && header.payload_bytes != 4 {
        return FrameError.FrameSize;
    }
    if header.kind == 8 && header.payload_bytes != 4 {
        return FrameError.FrameSize;
    }
    if header.kind == 2 && header.payload_bytes != 5 {
        return FrameError.FrameSize;
    }
    if header.kind == 5 && header.payload_bytes < 4 {
        return FrameError.FrameSize;
    }
    return FrameError.None;
}

fn frame_stream_zero(kind: u8) -> bool {
    return kind == 4 || kind == 6 || kind == 7;
}

fn frame_stream_nonzero(kind: u8) -> bool {
    return kind == 0 || kind == 1 || kind == 2 || kind == 3 || kind == 5 || kind == 9;
}

fn encode_frame_header(out: u8[>..]&, header: FrameHeader, byte_limit: i64) -> FrameError {
    if byte_limit < FRAME_HEADER_BYTES || out.len > byte_limit - FRAME_HEADER_BYTES {
        return FrameError.OutputLimit;
    }
    var encoded: u8[9] = [0; 9];
    let result = encode_frame_header_bytes(encoded, header);
    if result != FrameError.None {
        return result;
    }
    out.append(encoded);
    return FrameError.None;
}

fn encode_frame_header_bytes(target: u8[:], header: FrameHeader) -> FrameError {
    if target.len != FRAME_HEADER_BYTES {
        return FrameError.OutputLimit;
    }
    let validation = validate_frame_header(header);
    if validation != FrameError.None {
        return validation;
    }
    if header.payload_bytes > DEFAULT_MAX_FRAME_BYTES {
        return FrameError.FrameSize;
    }
    target[0] = (header.payload_bytes >> 16) as! u8;
    target[1] = (header.payload_bytes >> 8) as! u8;
    target[2] = header.payload_bytes as! u8;
    target[3] = header.kind;
    target[4] = header.flags;
    target[5] = ((header.stream_id >> 24) & 127) as! u8;
    target[6] = (header.stream_id >> 16) as! u8;
    target[7] = (header.stream_id >> 8) as! u8;
    target[8] = header.stream_id as! u8;
    return FrameError.None;
}

fn read_frame(decoder: FrameDecoder&, input: u8[:]) -> FrameRead {
    if decoder.failed {
        return FrameRead {
            error: FrameError.InvalidHeader,
            ..
        };
    }
    let header = read_frame_header(decoder, input);
    if header.error != FrameError.None {
        return header;
    }
    let payload = read_frame_payload(decoder, input[header.consumed_bytes..]);
    return FrameRead {
        error: payload.error,
        consumed_bytes: header.consumed_bytes + payload.consumed_bytes,
        frame: payload.frame,
    };
}

fn read_frame_header(decoder: FrameDecoder&, input: u8[:]) -> FrameRead {
    var consumed_bytes: i64 = 0;
    while decoder.header_used < FRAME_HEADER_BYTES && consumed_bytes < input.len {
        decoder.header_bytes[decoder.header_used] = input[consumed_bytes];
        decoder.header_used += 1;
        consumed_bytes += 1;
    }
    if decoder.header_used < FRAME_HEADER_BYTES {
        return FrameRead {
            error: FrameError.NeedMore,
            consumed_bytes: consumed_bytes,
            ..
        };
    }
    if decoder.payload_used == 0 {
        let parsed = parse_frame_header(decoder.header_bytes, DEFAULT_MAX_FRAME_BYTES);
        if parsed.error != FrameError.None {
            decoder.failed = true;
            return FrameRead {
                error: parsed.error,
                consumed_bytes: consumed_bytes,
                ..
            };
        }
        decoder.current = parsed.header;
    }
    return FrameRead {
        error: FrameError.None,
        consumed_bytes: consumed_bytes,
        ..
    };
}

fn read_frame_payload(decoder: FrameDecoder&, input: u8[:]) -> FrameRead {
    var consumed_bytes: i64 = 0;
    let remaining_bytes = decoder.current.payload_bytes - decoder.payload_used;
    var copied_bytes = remaining_bytes;
    if copied_bytes > input.len {
        copied_bytes = input.len;
    }
    if copied_bytes > 0 {
        decoder.payload.resize(decoder.payload_used + copied_bytes, 0);
        for index in copied_bytes {
            decoder.payload[decoder.payload_used + index] = input[index];
        }
        decoder.payload_used += copied_bytes;
        consumed_bytes += copied_bytes;
    }
    if decoder.payload_used < decoder.current.payload_bytes {
        return FrameRead {
            error: FrameError.NeedMore,
            consumed_bytes: consumed_bytes,
            ..
        };
    }
    return read_frame_finish(decoder, consumed_bytes);
}

fn read_frame_finish(decoder: FrameDecoder&, consumed_bytes: i64) -> FrameRead {
    let payload_error = validate_frame_payload(decoder.current, decoder.payload[..decoder.payload_used]);
    if payload_error != FrameError.None {
        decoder.failed = true;
        return FrameRead {
            error: payload_error,
            consumed_bytes: consumed_bytes,
            ..
        };
    }
    if decoder.continuation_stream_id != 0 {
        if decoder.current.kind != 9 || decoder.current.stream_id != decoder.continuation_stream_id {
            decoder.failed = true;
            return FrameRead {
                error: FrameError.ProtocolError,
                consumed_bytes: consumed_bytes,
                ..
            };
        }
        if decoder.current.flags & 4 != 0 {
            decoder.continuation_stream_id = 0;
        }
    } else if decoder.current.kind == 9 {
        decoder.failed = true;
        return FrameRead {
            error: FrameError.ProtocolError,
            consumed_bytes: consumed_bytes,
            ..
        };
    } else if (decoder.current.kind == 1 || decoder.current.kind == 5)
        && decoder.current.flags & 4 == 0 {
        decoder.continuation_stream_id = decoder.current.stream_id;
    }
    let payload_bytes = decoder.payload_used;
    let frame = FrameView {
        header: decoder.current,
        payload: decoder.payload[..payload_bytes],
    };
    decoder.header_used = 0;
    decoder.payload_used = 0;
    return FrameRead {
        error: FrameError.None,
        consumed_bytes: consumed_bytes,
        frame: frame,
    };
}

fn validate_frame_payload(header: FrameHeader, payload: u8[:]) -> FrameError {
    if header.kind == 1 || header.kind == 0 || header.kind == 5 {
        if header.flags & 8 != 0 {
            if payload.len == 0 {
                return FrameError.ProtocolError;
            }
            let padding_bytes = payload[0];
            if padding_bytes >= payload.len {
                return FrameError.ProtocolError;
            }
            if header.kind == 1 && header.flags & 32 != 0 && payload.len < padding_bytes + 6 {
                return FrameError.ProtocolError;
            }
            if header.kind == 5 && payload.len < padding_bytes + 5 {
                return FrameError.ProtocolError;
            }
        } else if header.kind == 1 && header.flags & 32 != 0 && payload.len < 5 {
            return FrameError.ProtocolError;
        } else if header.kind == 5 && payload.len < 4 {
            return FrameError.ProtocolError;
        }
    }
    return FrameError.None;
}
