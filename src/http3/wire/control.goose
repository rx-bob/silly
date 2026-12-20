namespace http3_wire;

struct Http3ControlState {
    has_peer_control_stream: bool = false,
    peer_control_stream_id: u64 = 0,
    has_qpack_encoder_stream: bool = false,
    qpack_encoder_stream_id: u64 = 0,
    has_qpack_decoder_stream: bool = false,
    qpack_decoder_stream_id: u64 = 0,
    settings_received: bool = false,
    peer_settings: Http3Settings = Http3Settings {
    },
    has_goaway: bool = false,
    last_goaway_id: u64 = 0,
}

struct ControlStepResult {
    ok: bool = true,
    error_code: u64 = H3_NO_ERROR,
    has_priority_update: bool = false,
    priority_stream_id: u64 = 0,
    priority: H3Priority = H3Priority {
    },
}

fn control_ok() -> ControlStepResult {
    return ControlStepResult {
        ok: true,
        error_code: H3_NO_ERROR,
    };
}

fn control_err(code: u64) -> ControlStepResult {
    return ControlStepResult {
        ok: false,
        error_code: code,
    };
}

fn control_register_unidi_stream(
    state: Http3ControlState&,
    stream_id: u64,
    stream_type: u64,
) -> ControlStepResult {
    if stream_type == STREAM_CONTROL {
        if state.has_peer_control_stream {
            return control_err(H3_STREAM_CREATION_ERROR);
        }
        state.has_peer_control_stream = true;
        state.peer_control_stream_id = stream_id;
        return control_ok();
    }
    if stream_type == STREAM_PUSH {
        return control_err(H3_STREAM_CREATION_ERROR);
    }
    if stream_type == STREAM_QPACK_ENCODER {
        if state.has_qpack_encoder_stream {
            return control_err(H3_STREAM_CREATION_ERROR);
        }
        state.has_qpack_encoder_stream = true;
        state.qpack_encoder_stream_id = stream_id;
        return control_ok();
    }
    if stream_type == STREAM_QPACK_DECODER {
        if state.has_qpack_decoder_stream {
            return control_err(H3_STREAM_CREATION_ERROR);
        }
        state.has_qpack_decoder_stream = true;
        state.qpack_decoder_stream_id = stream_id;
        return control_ok();
    }
    return control_ok();
}

fn control_on_stream_close(state: Http3ControlState&, stream_id: u64) -> ControlStepResult {
    if (state.has_peer_control_stream && stream_id == state.peer_control_stream_id)
        || (state.has_qpack_encoder_stream && stream_id == state.qpack_encoder_stream_id)
        || (state.has_qpack_decoder_stream && stream_id == state.qpack_decoder_stream_id)
    {
        return control_err(H3_CLOSED_CRITICAL_STREAM);
    }
    return control_ok();
}

fn is_disallowed_control_frame(kind: u64) -> bool {
    return kind == FRAME_DATA
        || kind == FRAME_HEADERS
        || kind == FRAME_CANCEL_PUSH
        || kind == FRAME_PUSH_PROMISE
        || kind == FRAME_MAX_PUSH_ID;
}

fn control_handle_goaway(state: Http3ControlState&, payload: u8[:]) -> ControlStepResult {
    let dec = decode_varint(payload);
    if dec.status != VarintStatus.Ok || dec.consumed != payload.len {
        return control_err(H3_FRAME_ERROR);
    }
    let stream_id = dec.value;
    if (stream_id % 4) != 0 {
        return control_err(H3_ID_ERROR);
    }
    if state.has_goaway && stream_id > state.last_goaway_id {
        return control_err(H3_ID_ERROR);
    }
    state.has_goaway = true;
    state.last_goaway_id = stream_id;
    return control_ok();
}

fn control_on_frame(
    state: Http3ControlState&,
    kind: u64,
    payload: u8[:],
) -> ControlStepResult {
    if !state.settings_received {
        if kind != FRAME_SETTINGS {
            return control_err(H3_MISSING_SETTINGS);
        }
        let res = decode_settings_payload(payload);
        if !res.ok {
            return control_err(res.error_code);
        }
        state.settings_received = true;
        state.peer_settings = res.settings;
        return control_ok();
    }

    if kind == FRAME_SETTINGS || is_disallowed_control_frame(kind) {
        return control_err(H3_FRAME_UNEXPECTED);
    }

    if kind == FRAME_GOAWAY {
        return control_handle_goaway(state, payload);
    }

    if kind == FRAME_PRIORITY_UPDATE_REQUEST {
        let res = h3_decode_priority_update(payload);
        if !res.ok {
            return control_err(res.error_code);
        }
        return ControlStepResult {
            ok: true,
            error_code: H3_NO_ERROR,
            has_priority_update: true,
            priority_stream_id: res.stream_id,
            priority: res.priority,
        };
    }

    if kind == FRAME_PRIORITY_UPDATE_PUSH {
        return control_err(H3_ID_ERROR);
    }

    return control_ok();
}

fn check_field_section_size(actual_bytes: u64, max_bytes: u64) -> bool {
    return actual_bytes <= max_bytes;
}
