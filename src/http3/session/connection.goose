namespace http3;

import src.http3.qpack.codec;
import src.http3.session.streams;
import src.http3.wire.control;
import src.http3.wire.frames;

const H3_DEFAULT_BODY_BYTES_MAX: i64 = 65536;
const H3_DEFAULT_FIELD_SECTION_MAX: u64 = 16384;

const H3_ERR_NO_ERROR: u64 = 0x0100;
const H3_ERR_FRAME_UNEXPECTED: u64 = 0x0105;
const H3_ERR_EXCESSIVE_LOAD: u64 = 0x0107;
const H3_ERR_REQUEST_CANCELLED: u64 = 0x010c;
const H3_ERR_MESSAGE_ERROR: u64 = 0x010e;
const H3_ERR_QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;

struct H3FrameResult {
    ok: bool = true,
    error_code: u64 = H3_ERR_NO_ERROR,
    http_status: i64 = 0,
    ready_for_exec: bool = false,
}

struct H3RequestSlot {
    headers: http3_qpack::QpackFieldSection = http3_qpack::qpack_field_section_init(16384),
    fin_received: bool = false,
    body: u8[..65536] = [],
}

root struct H3ConnectionSession {
    conn: H3StreamConnection = H3StreamConnection {
    },
    streams: H3StreamOwner = H3StreamOwner {
    },
    control: http3_wire::Http3ControlState = http3_wire::Http3ControlState {
    },
    requests: H3RequestSlot[>..] = [],
    body_bytes_max: i64 = H3_DEFAULT_BODY_BYTES_MAX,
    field_section_max: u64 = H3_DEFAULT_FIELD_SECTION_MAX,
}

fn h3_session_init(session: H3ConnectionSession&, conn_slot: i64, conn_gen: u64,
    max_streams: i64, body_bytes_max: i64, field_section_max: u64) {
        let cap = if max_streams > H3_MAX_STREAMS {
            H3_MAX_STREAMS
        } else if max_streams <= 0 {
            H3_MAX_STREAMS
        } else {
            max_streams
        };
        session.conn = H3StreamConnection {
            slot: conn_slot,
            generation: conn_gen,
            max_streams: cap,
        };
        h3_stream_owner_init(session.streams, cap);
        session.control = http3_wire::Http3ControlState {
        };
        session.requests.resize(0, H3RequestSlot {
        });
        session.body_bytes_max = if body_bytes_max > 0 {
            body_bytes_max
        } else {
            H3_DEFAULT_BODY_BYTES_MAX
        };
        session.field_section_max = if field_section_max > 0 {
            field_section_max
        } else {
            H3_DEFAULT_FIELD_SECTION_MAX
        };
    }

fn h3_is_client_bidi_stream(stream_id: i64) -> bool {
    return stream_id >= 0 && stream_id % 4 == 0;
}

fn h3_is_client_unidi_stream(stream_id: i64) -> bool {
    return stream_id >= 0 && stream_id % 4 == 2;
}

fn h3_session_on_unidi_stream(
    session: H3ConnectionSession&,
    stream_id: u64,
    stream_type: u64
) -> http3_wire::ControlStepResult {
    return http3_wire::control_register_unidi_stream(session.control, stream_id, stream_type);
}

fn h3_session_open_request(session: H3ConnectionSession&, stream_id: i64) -> H3StreamKey {
    let key = h3_stream_open(session.streams, session.conn, stream_id);
    if key.slot >= 0 {
        while session.requests.len <= key.slot {
            session.requests.push(H3RequestSlot {
                headers: http3_qpack::qpack_field_section_init(session.field_section_max as i64),
            });
        }
        session.requests[key.slot] = H3RequestSlot {
            headers: http3_qpack::qpack_field_section_init(session.field_section_max as i64),
        };
    }
    return key;
}

/// Looks up an open stream by `stream_id` in O(active), returning an invalid key if not found.
fn h3_session_lookup_stream(session: H3ConnectionSession&, stream_id: i64) -> H3StreamKey {
    for slot_idx in session.streams.active_slots {
        let slot .= session.streams.slots[slot_idx];
        if slot.phase != H3StreamPhase.Free && slot.key.stream_id == stream_id {
            return slot.key;
        }
    }
    return H3StreamKey {
    };
}

fn h3_handle_headers_frame(session: H3ConnectionSession&, slot: H3StreamSlot&,
    req: H3RequestSlot&, payload: u8[:]) -> H3FrameResult {
        if !http3_wire::check_field_section_size(payload.len as u64, session.field_section_max) {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_EXCESSIVE_LOAD,
            };
        }
        if !slot.headers_received {
            let max_size = session.field_section_max as i64;
            let status = http3_qpack::decode_qpack_field_section(payload, max_size, req.headers);
            if status != http3_qpack::QpackStatus.Ok {
                return H3FrameResult {
                    ok: false,
                    error_code: H3_ERR_QPACK_DECOMPRESSION_FAILED,
                };
            }
            slot.headers_received = true;
            return H3FrameResult {
                ok: true,
            };
        }
        if slot.trailers_received {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_FRAME_UNEXPECTED,
            };
        }
        var trailers = http3_qpack::qpack_field_section_init(session.field_section_max as i64);
        let status = http3_qpack::decode_qpack_field_section(payload, session.field_section_max as i64, trailers);
        if status != http3_qpack::QpackStatus.Ok {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_QPACK_DECOMPRESSION_FAILED,
            };
        }
        slot.trailers_received = true;
        return H3FrameResult {
            ok: true,
        };
    }

fn h3_handle_data_frame(session: H3ConnectionSession&, slot: H3StreamSlot&,
    req: H3RequestSlot&, payload: u8[:]) -> H3FrameResult {
        if !slot.headers_received || slot.trailers_received {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_FRAME_UNEXPECTED,
            };
        }
        let effective_body_max = if session.body_bytes_max < req.body.cap {
            session.body_bytes_max
        } else {
            req.body.cap
        };
        if slot.body_bytes + payload.len > effective_body_max {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_REQUEST_CANCELLED,
                http_status: 413,
            };
        }
        for b in payload {
            req.body.push(b);
        }
        slot.body_bytes += payload.len;
        return H3FrameResult {
            ok: true,
        };
    }

fn h3_session_on_bidi_frame(session: H3ConnectionSession&, key: H3StreamKey,
    frame_type: u64, payload: u8[:], fin: bool) -> H3FrameResult {
        if !h3_stream_current(session.streams, key) {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_REQUEST_CANCELLED,
            };
        }
        let slot .= session.streams.slots[key.slot];
        let req .= session.requests[key.slot];
        var res = H3FrameResult {
            ok: true,
        };
        if frame_type == http3_wire::FRAME_HEADERS {
            res = h3_handle_headers_frame(session, slot, req, payload);
        } else if frame_type == http3_wire::FRAME_DATA {
            res = h3_handle_data_frame(session, slot, req, payload);
        } else if !http3_wire::is_grease_id(frame_type) {
            return H3FrameResult {
                ok: false,
                error_code: H3_ERR_FRAME_UNEXPECTED,
            };
        }
        if !res.ok {
            return res;
        }
        if fin {
            slot.phase = H3StreamPhase.HalfClosedRemote;
            req.fin_received = true;
        }
        return H3FrameResult {
            ok: true,
            error_code: H3_ERR_NO_ERROR,
            ready_for_exec: slot.headers_received && req.fin_received,
        };
    }
