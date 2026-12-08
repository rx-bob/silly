namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.http2.hpack.hpack;
import src.http2.session.admission.delay;
import src.http2.session.drain.types;
import src.http2.session.observations.observations;
import src.http2.session.output;
import src.http2.session.streams;
import src.http2.wire.frames;
import src.http2.wire.settings;

const H2_HEADER_BLOCK_MAX = 32768;
const H2_CONTROL_CAP = 64;
struct H2ControlFrame {
    kind: u8,
    flags: u8,
    stream_id: i64,
    key: H2StreamKey = H2StreamKey {
    },
    bytes: u8[..24] = [],
}

struct H2ConnectionState {
    admission_delay: H2AdmissionDelay = H2AdmissionDelay {
    },
    generation: u64 = 0,
    limits: Http2Limits = Http2Limits {
    },
    decoder: http2_wire::FrameDecoder = http2_wire::FrameDecoder {
        current: http2_wire::FrameHeader {
        },
        ..
    },
    hpack: hpack::HpackDecoder = hpack::HpackDecoder {
    },
    settings: http2_wire::ConnectionSettings = http2_wire::ConnectionSettings {
    },
    streams: H2StreamConnection = H2StreamConnection {
    },
    window: H2Window = H2Window {
    },
    offer: H2WriteOffer = H2WriteOffer {
    },
    controls: H2ControlFrame[H2_CONTROL_CAP] = [H2ControlFrame {
            kind: 0,
            flags: 0,
            stream_id: 0
        }; H2_CONTROL_CAP],
    control_read: i64 = 0,
    control_count: i64 = 0,
    header_fragment: u8[..H2_HEADER_BLOCK_MAX] = [],
    block_stream: i64 = 0,
    block_end: bool = false,
    block_priority_error: bool = false,
    output_continuation: H2StreamKey = H2StreamKey {
    },
    live_keys: H2StreamKey[..H2_MAX_STREAMS] = [],
    ready_keys: H2StreamKey[..H2_MAX_STREAMS] = [],
    pending_keys: H2StreamKey[..H2_MAX_STREAMS] = [],
    peer_settings: bool = false,
    initial_ack: bool = false,
    running_requests: i64 = 0,
    streaming_requests: i64 = 0,
    server_work_blocked: bool = false,
    write_progress_ms: i64 = -1,
    drain_phase: H2DrainPhase = H2DrainPhase.Open,
    drain_requested_ms: i64 = -1,
    drain_announcement_ms: i64 = -1,
    drain_half_close_ms: i64 = -1,
    drain_cutoff: i64 = 0,
    drain_cutoff_frozen: bool = false,
    acted_stream_id: i64 = 0,
    last_goaway_stream_id: i64 = 0,
    peer_last_stream_id: i64 = H2_MAX_CREDIT,
    failed: bool = false,
}

struct H2RequestSlot {
    headers: hpack::HpackFields = hpack::HpackFields {
    },
    admission: BodyAdmission = BodyAdmission {
        cap: 0
    },
    policy: ResponsePolicyState = ResponsePolicyState {
    },
    completion: CompletionData = CompletionData {
    },
    access_selection: AccessLogSelection = AccessLogSelection {
    },
    access_started_us: i64 = -1,
    access_timestamp: u8[..64] = [],
    access_peer: u8[..64] = [],
    request_count: i64 = 0,
    request_received: i64 = 0,
    response_count: i64 = 0,
    response_sent: i64 = 0,
    response_base: i64 = 0,
    response_acked: i64 = 0,
    stream_output: bool = false,
    stream_input: bool = false,
    stream_dispatched: bool = false,
    running_permit: bool = false,
    streaming_permit: bool = false,
    pending: bool = false,
    pending_streaming: bool = false,
    execution_deadline: i64 = -1,
    input_delivered: i64 = 0,
    input_end_delivered: bool = false,
    output_finished: bool = true,
    cancelled: bool = false,
    header_block: u8[..H2_HEADER_BLOCK_MAX] = [],
    header_sent: i64 = 0,
    header_started: bool = false,
    response_ready: bool = false,
    response_header_list: i64 = 0,
    expectation: i32 = 0,
    discard_body: bool = false,
    head_valid: bool = false,
    response_started: bool = false,
}

let EMPTY_H2_CONNECTIONS: H2ConnectionState[0] = [];
let EMPTY_H2_REQUESTS: H2RequestSlot[0] = [];
let EMPTY_H2_BYTES: u8[0] = [];

struct H2OwnerStorage {
    connections: H2ConnectionState[:] = EMPTY_H2_CONNECTIONS,
    requests: H2RequestSlot[:] = EMPTY_H2_REQUESTS,
    request_payload: u8[:] = EMPTY_H2_BYTES,
    response_payload: u8[:] = EMPTY_H2_BYTES,
    test_observations: i64 = 0,
    dispatches_left: i64 = -1,
    streams: H2StreamOwner = H2StreamOwner {
    },
}

struct H2Turn {
    options: ServerOptions,
    hooks: HookState&,
    staging: u8[:] = EMPTY_H2_BYTES,
    events: i32 = 0,
    now: i64 = 0,
    dispatched: i64 = 0,
}

fn h2_request_payload(owner: H2OwnerStorage&, slot: i64) -> u8[:] {
    let stride = owner.request_payload.len / owner.requests.len;
    return owner.request_payload[slot * stride..(slot + 1) * stride];
}

fn h2_response_payload(owner: H2OwnerStorage&, slot: i64) -> u8[:] {
    let stride = owner.response_payload.len / owner.requests.len;
    return owner.response_payload[slot * stride..(slot + 1) * stride];
}

fn h2_control(session: H2ConnectionState&, kind: u8, flags: u8, stream_id: i64, bytes: u8[:],
    key: H2StreamKey = H2StreamKey {
    }) -> bool {
    if session.control_count >= session.controls.len || (kind != 7 && session.control_count >= session.controls.len - 1)
        || bytes.len > 24 {
        return false;
    }
    let index = (session.control_read + session.control_count) % session.controls.len;
    let control .= session.controls[index];
    control.kind = kind;
    control.flags = flags;
    control.stream_id = stream_id;
    control.key = key;
    control.bytes.clear();
    control.bytes.append(bytes);
    session.control_count += 1;
    return true;
}

fn h2_u32(value: i64) -> u8[4] {
    return [((value >> 24) & 255)as u8, ((value >> 16) & 255)as u8,
        ((value >> 8) & 255)as u8, (value & 255)as u8];
}

fn h2_frame_error_code(error: http2_wire::FrameError) -> i64 {
    return match error {
        FrameSize => 6,
        FlowControlError => 3,
        _ => 1,
    };
}

fn h2_control_code(session: H2ConnectionState&, kind: u8, id: i64, code: i64) -> bool {
    return h2_control(session, kind, 0, id, h2_u32(code));
}

fn h2_fail(session: H2ConnectionState&, code: i64) {
    if session.failed {
        return;
    }
    session.failed = true;
    let last_id = if session.drain_cutoff_frozen {
        session.drain_cutoff
    } else {
        session.acted_stream_id
    };
    let last = h2_u32(last_id);
    let error = h2_u32(code);
    var payload: u8[..8] = [];
    payload.append(last);
    payload.append(error);
    h2_control(session, 7, 0, 0, payload);
}

fn h2_queue_initial_settings(session: H2ConnectionState&) {
    let advertised = h2_u32(session.limits.max_streams);
    let initial_stream_window = h2_u32(min(H2_INITIAL_CREDIT, session.limits.input_window_bytes));
    let payload: u8[18] = [
        0, 3, advertised[0], advertised[1], advertised[2], advertised[3],
        0, 6, 0, 0, 64, 0,
        0, 4, initial_stream_window[0], initial_stream_window[1], initial_stream_window[2], initial_stream_window[3],
    ];
    assert(h2_control(session, 4, 0, 0, payload));
    h2_receive_target(session.window, max(H2_INITIAL_CREDIT, session.limits.input_window_bytes), 0);
}

fn h2_next_control(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    while session.control_count > 0 {
        let control .= session.controls[session.control_read];
        let live = control.key.slot < 0 || (h2_stream_current(owner.streams, control.key)
            && !owner.requests[control.key.slot].cancelled);
        session.control_read = (session.control_read + 1) % session.controls.len;
        session.control_count -= 1;
        if live {
            return h2_offer_start(session.offer, control.kind, control.flags, control.stream_id, control.bytes);
        }
    }
    return false;
}

fn h2_slot_ready(owner: H2OwnerStorage&, session: H2ConnectionState&, index: i64) -> bool {
    let stream .= owner.streams.slots[index];
    let request .= owner.requests[index];
    if stream.phase == H2StreamPhase.Free || stream.key.connection_slot != session.streams.slot
        || stream.key.connection_generation != session.generation || !request.response_ready || request.cancelled
        || stream.phase == H2StreamPhase.HalfClosedLocal {
        return false;
    }
    return request.header_sent < request.header_block.len || !request.header_started
        || (request.stream_output && request.output_finished && request.response_sent == request.response_count)
        || h2_data_credit(session.window, stream.window, request.response_count - request.response_sent,
        session.settings.max_frame_size) > 0;
}

fn h2_remove_key(keys: H2StreamKey[..H2_MAX_STREAMS]&, key: H2StreamKey) {
    for index in keys.len {
        if !h2_stream_key_equal(keys[index], key) {
            continue;
        }
        for next in index + 1..keys.len {
            keys[next - 1] = keys[next];
        }
        keys.resize(keys.len - 1, H2StreamKey {
            });
        return;
    }
}

fn h2_track_open(session: H2ConnectionState&, key: H2StreamKey) {
    assert(session.live_keys.len < session.live_keys.cap);
    session.live_keys.push(key);
}

fn h2_untrack(session: H2ConnectionState&, key: H2StreamKey) {
    h2_remove_key(session.live_keys, key);
    h2_remove_key(session.ready_keys, key);
    h2_remove_key(session.pending_keys, key);
}

fn h2_mark_ready(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey) {
    if !h2_stream_current(owner.streams, key) || !h2_slot_ready(owner, session, key.slot)
        || (!h2_offer_empty(session.offer) && h2_stream_key_equal(session.offer.stream, key))
        || h2_stream_key_equal(session.output_continuation, key) {
        h2_remove_key(session.ready_keys, key);
        return;
    }
    for candidate in session.ready_keys {
        if h2_stream_key_equal(candidate, key) {
            return;
        }
    }
    assert(session.ready_keys.len < session.ready_keys.cap);
    session.ready_keys.push(key);
}

fn h2_refresh_connection(owner: H2OwnerStorage&, session: H2ConnectionState&) {
    for key in session.live_keys {
        h2_mark_ready(owner, session, key);
    }
}

fn h2_stream_credit_target(session: H2ConnectionState&, request: H2RequestSlot&) -> i64 {
    if !session.initial_ack {
        return H2_INITIAL_CREDIT;
    }
    if request.streaming_permit {
        return session.limits.input_window_bytes;
    }
    return min(H2_INITIAL_CREDIT, session.limits.input_window_bytes);
}

fn h2_update_stream_credit(session: H2ConnectionState&, stream: H2StreamSlot&, request: H2RequestSlot&) {
    let retained = if !request.discard_body && (request.stream_input || request.pending_streaming) {
        request.request_count - request.input_delivered
    } else {
        0
    };
    h2_receive_target(stream.window, h2_stream_credit_target(session, request), retained);
}

fn h2_peer_waiting(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    for key in session.live_keys {
        let request .= owner.requests[key.slot];
        let stream .= owner.streams.slots[key.slot];
        if request.cancelled || request.completion.execution == ExecutionOutcome.Queued {
            continue;
        }
        if stream.phase == H2StreamPhase.HalfClosedLocal
            || (stream.phase == H2StreamPhase.Open && !request.pending
            && (!request.stream_dispatched || (request.stream_input
            && request.input_delivered >= request.request_count))) {
            return true;
        }
        if request.response_count > request.response_sent
            && h2_data_credit(session.window, stream.window, request.response_count - request.response_sent,
            session.settings.max_frame_size) == 0 {
            return true;
        }
    }
    return false;
}

fn h2_next_pending(owner: H2OwnerStorage&, session: H2ConnectionState&) -> H2StreamKey {
    if !session.failed && !h2_delay_active(session) && session.running_requests < session.limits.max_running_requests {
        for key in session.pending_keys {
            if !h2_stream_current(owner.streams, key) {
                continue;
            }
            let request .= owner.requests[key.slot];
            if request.pending && !request.cancelled && (!request.pending_streaming
                || session.streaming_requests < session.limits.max_streaming_requests) {
                return key;
            }
        }
    }
    return H2StreamKey {
    };
}

fn h2_pending_ready(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    return h2_next_pending(owner, session).slot >= 0;
}

fn h2_credit_ready(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    if session.window.grant_pending > 0 {
        return true;
    }
    for key in session.live_keys {
        if owner.streams.slots[key.slot].window.grant_pending > 0 && !owner.requests[key.slot].cancelled {
            return true;
        }
    }
    return false;
}

fn h2_next_credit(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    if session.window.grant_pending > 0 {
        let amount = h2_receive_offer(session.window);
        return h2_offer_start(session.offer, 8, 0, 0, h2_u32(amount));
    }
    for key in session.live_keys {
        let stream .= owner.streams.slots[key.slot];
        if stream.window.grant_pending > 0 && !owner.requests[key.slot].cancelled {
            let amount = h2_receive_offer(stream.window);
            return h2_offer_start(session.offer, 8, 0, key.stream_id, h2_u32(amount));
        }
    }
    return false;
}

fn h2_output_ready(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    return session.failed || !h2_offer_empty(session.offer) || session.control_count > 0
        || session.drain_phase == H2DrainPhase.AnnouncementPending
        || session.drain_phase == H2DrainPhase.FinalPending
        || session.output_continuation.slot >= 0 || session.ready_keys.len > 0
        || h2_credit_ready(owner, session);
}

fn h2_schedule_slot(owner: H2OwnerStorage&, session: H2ConnectionState&, index: i64) -> bool {
    let stream .= owner.streams.slots[index];
    let request .= owner.requests[index];
    if !request.header_started || request.header_sent < request.header_block.len {
        let first = !request.header_started;
        let amount = min(min(session.settings.max_frame_size, H2_FRAME_PAYLOAD),
            request.header_block.len - request.header_sent);
        let end = request.header_sent + amount == request.header_block.len;
        var flags: u8 = if end {
            4
        } else {
            0
        };
        if first && request.output_finished && request.response_count == 0 {
            flags |= 1;
        }
        if !h2_offer_start(session.offer, if first {
                1
            } else {
                9
            }, flags, stream.key.stream_id,
            request.header_block[request.header_sent..request.header_sent + amount]) {
            return false;
        }
        session.offer.stream = stream.key;
        session.offer.end_stream = end && request.output_finished && request.response_count == 0;
        request.header_started = true;
        request.header_sent += amount;
        session.output_continuation = if end {
            H2StreamKey {
            }
        } else {
            stream.key
        };
        return true;
    }
    let amount = h2_data_credit(session.window, stream.window, request.response_count - request.response_sent,
        min(session.settings.max_frame_size, H2_FRAME_PAYLOAD));
    if amount <= 0 {
        if request.stream_output && request.output_finished && request.response_sent == request.response_count {
            return h2_offer_data(session.offer, session.window, stream, "", true);
        }
        return false;
    }
    let payload = h2_response_payload(owner, index);
    let start = request.response_sent - request.response_base;
    return h2_offer_data(session.offer, session.window, stream,
        payload[start..start + amount],
        request.output_finished && request.response_sent + amount == request.response_count);
}

fn h2_schedule_output(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    if !h2_offer_empty(session.offer) {
        return true;
    }
    if session.output_continuation.slot >= 0 {
        if !h2_stream_current(owner.streams, session.output_continuation) {
            h2_fail(session, 2);
            return false;
        }
        return h2_schedule_slot(owner, session, session.output_continuation.slot);
    }
    if h2_next_control(owner, session) {
        return true;
    }
    if session.failed {
        return false;
    }
    if h2_next_credit(owner, session) {
        return true;
    }
    while session.ready_keys.len > 0 {
        let key = session.ready_keys[0];
        h2_remove_key(session.ready_keys, key);
        if h2_stream_current(owner.streams, key) && h2_slot_ready(owner, session, key.slot)
            && h2_schedule_slot(owner, session, key.slot) {
            return true;
        }
    }
    return false;
}
