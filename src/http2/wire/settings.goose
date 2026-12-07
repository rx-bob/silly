namespace http2_wire;

import.frames;

let SETTINGS_HEADER_TABLE_SIZE = 1;
let SETTINGS_ENABLE_PUSH = 2;
let SETTINGS_MAX_CONCURRENT_STREAMS = 3;
let SETTINGS_INITIAL_WINDOW_SIZE = 4;
let SETTINGS_MAX_FRAME_SIZE = 5;
let SETTINGS_MAX_HEADER_LIST_SIZE = 6;
let SETTINGS_ENABLE_CONNECT_PROTOCOL = 8;
let SETTINGS_ACK_FLAG = 1;
let ERROR_NO_ERROR = 0;
let ERROR_PROTOCOL_ERROR = 1;
let ERROR_FRAME_SIZE_ERROR = 6;

struct ConnectionSettings {
    header_table_size: i64 = 4096,
    enable_push: bool = true,
    max_concurrent_streams: i64 = 2147483647,
    initial_window_size: i64 = 65535,
    max_frame_size: i64 = DEFAULT_MAX_FRAME_BYTES,
    max_header_list_size: i64 = 2147483647,
    enable_connect_protocol: bool = false,
    local_settings_outstanding: i64 = 0,
    peer_settings_ack_pending: i64 = 0,
}

struct FrameBudget {
    bytes_remaining: i64 = 0,
    frames_remaining: i64 = 0,
}

struct SettingsResult {
    error: FrameError = FrameError.None,
    ack_received: bool = false,
    ack_required: bool = false,
}

struct ControlResult {
    error: FrameError = FrameError.None,
    connection_error: bool = false,
    reset_stream: bool = false,
    acknowledge_settings: bool = false,
    acknowledge_ping: bool = false,
    goaway_received: bool = false,
    reset_error_code: i64 = 0,
    goaway_last_stream_id: i64 = 0,
    goaway_error_code: i64 = 0,
    ping_payload: const u8[:] = "",
}

fn apply_settings(settings: ConnectionSettings&, payload: u8[:], flags: u8) -> SettingsResult {
    if flags & SETTINGS_ACK_FLAG != 0 {
        if payload.len != 0 {
            return SettingsResult {
                error: FrameError.FrameSize,
                ..
            };
        }
        if settings.local_settings_outstanding == 0 {
            return SettingsResult {
                error: FrameError.ProtocolError,
                ..
            };
        }
        settings.local_settings_outstanding -= 1;
        return SettingsResult {
            ack_received: true,
            ..
        };
    }
    if payload.len % 6 != 0 {
        return SettingsResult {
            error: FrameError.FrameSize,
            ..
        };
    }
    let validation = validate_settings(payload);
    if validation != FrameError.None {
        return SettingsResult {
            error: validation,
            ..
        };
    }
    var cursor: i64 = 0;
    while cursor < payload.len {
        let identifier = settings_u16(payload[cursor..cursor + 2]);
        let value = settings_u32(payload[cursor + 2..cursor + 6]);
        apply_setting(settings, identifier, value);
        cursor += 6;
    }
    settings.peer_settings_ack_pending += 1;
    return SettingsResult {
        ack_required: true,
        ..
    };
}

fn validate_settings(payload: u8[:]) -> FrameError {
    var cursor: i64 = 0;
    while cursor < payload.len {
        let identifier = settings_u16(payload[cursor..cursor + 2]);
        let value = settings_u32(payload[cursor + 2..cursor + 6]);
        if identifier == SETTINGS_ENABLE_PUSH && value > 1 {
            return FrameError.ProtocolError;
        }
        if identifier == SETTINGS_INITIAL_WINDOW_SIZE && value > 2147483647 {
            return FrameError.FlowControlError;
        }
        if identifier == SETTINGS_MAX_FRAME_SIZE
            && (value < DEFAULT_MAX_FRAME_BYTES || value > 16777215) {
            return FrameError.ProtocolError;
        }
        if identifier == SETTINGS_ENABLE_CONNECT_PROTOCOL && value > 1 {
            return FrameError.ProtocolError;
        }
        cursor += 6;
    }
    return FrameError.None;
}

fn apply_setting(settings: ConnectionSettings&, identifier: i64, value: i64) {
    if identifier == SETTINGS_HEADER_TABLE_SIZE {
        settings.header_table_size = value;
    } else if identifier == SETTINGS_ENABLE_PUSH {
        settings.enable_push = value == 1;
    } else if identifier == SETTINGS_MAX_CONCURRENT_STREAMS {
        settings.max_concurrent_streams = value;
    } else if identifier == SETTINGS_INITIAL_WINDOW_SIZE {
        settings.initial_window_size = value;
    } else if identifier == SETTINGS_MAX_FRAME_SIZE {
        settings.max_frame_size = value;
    } else if identifier == SETTINGS_MAX_HEADER_LIST_SIZE {
        settings.max_header_list_size = value;
    } else if identifier == SETTINGS_ENABLE_CONNECT_PROTOCOL {
        settings.enable_connect_protocol = value == 1;
    }
}

fn settings_u16(bytes: u8[:]) -> i64 {
    assert(bytes.len == 2);
    return (bytes[0]as i64 << 8) | bytes[1];
}

fn settings_u32(bytes: u8[:]) -> i64 {
    assert(bytes.len == 4);
    return (bytes[0]as i64 << 24)
        | (bytes[1]as i64 << 16)
        | (bytes[2]as i64 << 8)
        | bytes[3];
}

fn spend_frame_budget(budget: FrameBudget&, payload_bytes: i64) -> FrameError {
    if payload_bytes < 0 || payload_bytes > DEFAULT_MAX_FRAME_BYTES {
        return FrameError.FrameSize;
    }
    let frame_bytes = FRAME_HEADER_BYTES + payload_bytes;
    if budget.frames_remaining <= 0 || budget.bytes_remaining < frame_bytes {
        return FrameError.BudgetExhausted;
    }
    budget.bytes_remaining -= frame_bytes;
    budget.frames_remaining -= 1;
    return FrameError.None;
}

fn append_control_frame(
    out: u8[>..]&,
    header: FrameHeader,
    payload: u8[:],
    budget: FrameBudget&,
    output_limit: i64
) -> FrameError {
    if payload.len != header.payload_bytes {
        return FrameError.ProtocolError;
    }
    if out.len > output_limit - FRAME_HEADER_BYTES - payload.len {
        return FrameError.OutputLimit;
    }
    let available_budget = budget;
    let spent = spend_frame_budget(available_budget, payload.len);
    if spent != FrameError.None {
        return spent;
    }
    let encoded = encode_frame_header(out, header, output_limit);
    if encoded != FrameError.None {
        return encoded;
    }
    out.append(payload);
    budget.bytes_remaining = available_budget.bytes_remaining;
    budget.frames_remaining = available_budget.frames_remaining;
    return FrameError.None;
}

fn append_settings_frame(
    out: u8[>..]&,
    settings: ConnectionSettings&,
    budget: FrameBudget&,
    output_limit: i64
) -> FrameError {
    if spend_frame_budget(budget, 0) != FrameError.None {
        return FrameError.BudgetExhausted;
    }
    let header = FrameHeader {
        payload_bytes: 0,
        kind: 4,
        ..
    };
    let result = encode_frame_header(out, header, output_limit);
    if result != FrameError.None {
        budget.bytes_remaining += FRAME_HEADER_BYTES;
        budget.frames_remaining += 1;
        return result;
    }
    settings.local_settings_outstanding += 1;
    return FrameError.None;
}

fn append_initial_server_settings(
    out: u8[>..]&,
    settings: ConnectionSettings&,
    budget: FrameBudget&,
    output_limit: i64
) -> FrameError {
    let payload: u8[12] = [
        0, 3, 0, 0, 0, 2,
        0, 6, 0, 0, 64, 0,
    ];
    if out.len > output_limit - FRAME_HEADER_BYTES - payload.len {
        return FrameError.OutputLimit;
    }
    let available_budget = budget;
    let spent = spend_frame_budget(available_budget, payload.len);
    if spent != FrameError.None {
        return spent;
    }
    let header = FrameHeader {
        payload_bytes: payload.len,
        kind: 4,
        ..
    };
    let encoded = encode_frame_header(out, header, output_limit);
    if encoded != FrameError.None {
        return encoded;
    }
    out.append(payload);
    budget.bytes_remaining = available_budget.bytes_remaining;
    budget.frames_remaining = available_budget.frames_remaining;
    settings.local_settings_outstanding += 1;
    return FrameError.None;
}

fn append_settings_ack(out: u8[>..]&, settings: ConnectionSettings&, budget: FrameBudget&, output_limit: i64)
    -> FrameError {
    if settings.peer_settings_ack_pending == 0 {
        return FrameError.ProtocolError;
    }
    let header = FrameHeader {
        payload_bytes: 0,
        kind: 4,
        flags: SETTINGS_ACK_FLAG,
        ..
    };
    let result = append_control_frame(out, header, "", budget, output_limit);
    if result == FrameError.None {
        settings.peer_settings_ack_pending -= 1;
    }
    return result;
}

fn append_ping_ack(out: u8[>..]&, payload: u8[:], budget: FrameBudget&, output_limit: i64) -> FrameError {
    if payload.len != 8 {
        return FrameError.FrameSize;
    }
    return append_control_frame(out, FrameHeader {
            payload_bytes: 8,
            kind: 6,
            flags: SETTINGS_ACK_FLAG,
            ..
        }, payload, budget, output_limit);
}

fn inspect_control_frame(header: FrameHeader, payload: u8[:], settings: ConnectionSettings&) -> ControlResult {
    if payload.len != header.payload_bytes {
        return ControlResult {
            error: FrameError.ProtocolError,
            connection_error: true,
            ..
        };
    }
    if header.kind == 4 {
        let applied = apply_settings(settings, payload, header.flags);
        return ControlResult {
            error: applied.error,
            connection_error: applied.error != FrameError.None,
            acknowledge_settings: applied.ack_required,
            ..
        };
    }
    if header.kind == 6 {
        if header.flags & SETTINGS_ACK_FLAG != 0 {
            return ControlResult {
                ..
            };
        }
        return ControlResult {
            acknowledge_ping: true,
            ping_payload: payload,
            ..
        };
    }
    if header.kind == 3 {
        return ControlResult {
            reset_stream: true,
            reset_error_code: settings_u32(payload),
            ..
        };
    }
    if header.kind == 7 {
        return ControlResult {
            goaway_received: true,
            goaway_last_stream_id: settings_u32(payload[..4]) & 2147483647,
            goaway_error_code: settings_u32(payload[4..8]),
            ..
        };
    }
    if header.kind == 5 {
        return ControlResult {
            error: FrameError.ProtocolError,
            connection_error: true,
            ..
        };
    }
    return ControlResult {
        ..
    };
}
