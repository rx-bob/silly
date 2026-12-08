namespace silly;

import src.http2.session.admission.delay;
import src.http2.session.connection;
import src.http2.session.frame_events;
import src.http2.session.observations.observations;
import src.http2.session.responses;
import src.http2.session.streams;

fn h2_acquire_permits(session: H2ConnectionState&, request: H2RequestSlot&, streaming: bool) -> bool {
    if request.running_permit || request.streaming_permit
        || session.running_requests >= session.limits.max_running_requests
        || (streaming && session.streaming_requests >= session.limits.max_streaming_requests) {
        return false;
    }
    request.running_permit = true;
    session.running_requests += 1;
    if streaming {
        request.streaming_permit = true;
        session.streaming_requests += 1;
    }
    return true;
}

fn h2_release_streaming_permit(session: H2ConnectionState&, request: H2RequestSlot&) {
    if request.streaming_permit {
        request.streaming_permit = false;
        session.streaming_requests -= 1;
    }
}

fn h2_release_permits(session: H2ConnectionState&, request: H2RequestSlot&) {
    h2_release_streaming_permit(session, request);
    if request.running_permit {
        request.running_permit = false;
        session.running_requests -= 1;
    }
    request.pending = false;
    request.pending_streaming = false;
}

fn h2_dispatch_pending<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, turn: H2Turn&,
    driver: D&) {
    while turn.dispatched < turn.options.dispatches_per_turn && owner.dispatches_left != 0 {
        let next = h2_next_pending(owner, session);
        if next.slot < 0 {
            return;
        }
        if !h2_dispatch_request(owner, session, next, turn, driver,
            owner.requests[next.slot].pending_streaming, H, E, O) {
            h2_reset_request(owner, session, next.stream_id, 1, driver, turn.hooks, O);
        }
    }
}

fn h2_enqueue_pending(session: H2ConnectionState&, request: H2RequestSlot&, key: H2StreamKey,
    streaming: bool) {
    if !request.pending {
        assert(session.pending_keys.len < session.pending_keys.cap);
        session.pending_keys.push(key);
    }
    request.pending = true;
    request.pending_streaming = streaming;
}

fn h2_dequeue_pending(session: H2ConnectionState&, request: H2RequestSlot&, key: H2StreamKey) {
    h2_remove_key(session.pending_keys, key);
    request.pending = false;
    request.pending_streaming = false;
}

fn h2_reserve_dispatch(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    turn: H2Turn&, streaming_input: bool) -> bool {
    let request .= owner.requests[key.slot];
    if h2_delay_active(session) {
        h2_enqueue_pending(session, request, key, streaming_input);
        return false;
    }
    if !request.pending && h2_pending_ready(owner, session) {
        h2_enqueue_pending(session, request, key, streaming_input);
        return false;
    }
    if turn.dispatched >= turn.options.dispatches_per_turn || owner.dispatches_left == 0
        || !h2_acquire_permits(session, request, streaming_input) {
        h2_enqueue_pending(session, request, key, streaming_input);
        return false;
    }
    h2_dequeue_pending(session, request, key);
    turn.dispatched += 1;
    if owner.dispatches_left > 0 {
        owner.dispatches_left -= 1;
    }
    h2_observe_admission(owner, session, key, turn.hooks);
    return true;
}
