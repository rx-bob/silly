namespace silly;

import src.http2.session.connection;
import src.http2.session.frame_events;
import src.http2.session.responses;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_driver;
import src.streaming.metadata.stream_metadata;
import src.streaming.stream_flow.stream_stage;
import src.streaming.stream_flow.stream_transport;

fn h2_select_stream_slot(driver: NoState&, options: ServerOptions, key: H2StreamKey) {
}

fn h2_select_stream_slot<R>(driver: RoutePlan<R>&, options: ServerOptions, key: H2StreamKey) {
}

fn h2_select_stream_slot<R, A>(driver: RouteDriver<R, A> & , options: ServerOptions, key: H2StreamKey) {
}

fn h2_select_stream_slot<R, A>(driver: LifecycleDriver<R, A> & , options: ServerOptions, key: H2StreamKey) {
}

fn h2_select_stream_slot<R, A, S>(driver: StreamDriver<R, A, S> & , options: ServerOptions, key: H2StreamKey) {
    driver.current = options.connections_max + key.slot;
}

struct H2StreamStage {
    key: H2StreamKey,
    slot: i64,
    header_limit: i64,
    method: const u8[:],
    input: bool,
}

fn h2_stage_stream_response(driver: NoState&, owner: H2OwnerStorage&, session: H2ConnectionState&,
    response: Response&, stage: H2StreamStage) -> bool {
    return false;
}

fn h2_stage_stream_response<R>(driver: RoutePlan<R>&, owner: H2OwnerStorage&, session: H2ConnectionState&,
    response: Response&, stage: H2StreamStage) -> bool {
    return false;
}

fn h2_stage_stream_response<R, A>(driver: RouteDriver<R, A> & , owner: H2OwnerStorage&, session: H2ConnectionState&,
    response: Response&, stage: H2StreamStage) -> bool {
    return false;
}

fn h2_stage_stream_response<R, A>(driver: LifecycleDriver<R, A> & , owner: H2OwnerStorage&, session: H2ConnectionState&,
    response: Response&, stage: H2StreamStage) -> bool {
    return false;
}

fn h2_stage_stream_response<R, A, S>(driver: StreamDriver<R, A, S> & , owner: H2OwnerStorage&,
    session: H2ConnectionState&,
    response: Response&, stage: H2StreamStage) -> bool {
    let slot .= driver.slots[stage.slot];
    let request .= owner.requests[stage.key.slot];
    if !slot.start.selected {
        return false;
    }
    slot.deferred = slot.start.defer_headers;
    let wire = ResponseWireOptions {
        request_method: stage.method,
        ..
    };
    if slot.deferred {
        if retain_stream_head(slot, response, wire, stage.header_limit) != ResponseError.None {
            return false;
        }
    } else {
        let plan = h2_encode_response(response, wire, session.settings.max_header_list_size, request.header_block);
        if plan.error != ResponseError.None {
            return false;
        }
        request.response_ready = true;
        request.response_header_list = plan.header_list_bytes;
        request.output_finished = plan.body_bytes == 0;
        slot.fixed_remaining = plan.body_bytes;
    }
    var identity = Connection {
        generation: stage.key.connection_generation,
        request_generation: stage.key.slot_generation,
        slot: stage.slot,
        ..
    };
    initialize_stream_slot(slot, identity);
    request.stream_output = true;
    request.stream_input = stage.input && slot.input_enabled && !request.output_finished;
    request.stream_dispatched = true;
    if slot.deferred {
        request.output_finished = false;
    }
    h2_mark_ready(owner, session, stage.key);
    return true;
}

fn h2_finalize_stream_head<S>(slot: StreamSlot<S>&, request: H2RequestSlot&, session: H2ConnectionState&) -> bool {
    let metadata = slot.producer.continuation.metadata;
    var fields: HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var response = Response {
        limits: slot.retained_limits,
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        phase: ResponsePhase.Prepared,
        status: metadata.status,
        mode: ResponseBodyMode.Stream,
        ..
    };
    if restore_stream_headers(slot, response) != ResponseError.None {
        return false;
    }
    var options = ResponseWireOptions {
        request_method: slot.request_method,
        stream_length: metadata.representation_length,
        ..
    };
    if slot.request_method == "HEAD" || metadata.status == 304 {
        options.representation_length = metadata.representation_length;
    }
    let plan = h2_encode_response(response, options, session.settings.max_header_list_size, request.header_block);
    if plan.error != ResponseError.None {
        return false;
    }
    slot.fixed_remaining = plan.body_bytes;
    slot.deferred = false;
    request.response_ready = true;
    request.response_header_list = plan.header_list_bytes;
    request.output_finished = plan.body_bytes == 0;
    request.completion.status = metadata.status;
    return true;
}

fn h2_stream_poll<R, A, S>(storage: ServerStorage&, options: ServerOptions, driver: StreamDriver<R, A, S> & ,
    now: i64) -> i64 {
    var timeout: i64 = options.poll_timeout_ms;
    for index in storage.http2.requests.len {
        let slot .= driver.slots[options.connections_max + index];
        let request .= storage.http2.requests[index];
        let stream = storage.http2.streams.slots[index];
        if slot.active && (stream.phase == H2StreamPhase.Free || request.cancelled) {
            return 0;
        }
        if !slot.active {
            continue;
        }
        if request.response_sent > request.response_acked {
            return 0;
        }
        if request.stream_input && ((request.input_delivered < request.request_count
            && stream_event_ready(slot.producer, StreamEvent.Input {
                bytes: ""
            }, now))
            || (stream.phase == H2StreamPhase.HalfClosedRemote && !request.input_end_delivered
            && stream_event_ready(slot.producer, StreamEvent.InputEnd, now))) {
            return 0;
        }
        if request.response_sent == request.response_count && !request.output_finished {
            timeout = min(timeout, stream_wait_ms(slot.producer, now));
        }
    }
    return timeout;
}

fn h2_stream_input<S, F>(slot: StreamSlot<S>&, request: H2RequestSlot&, stream: H2StreamSlot&,
    session: H2ConnectionState&, body: u8[:], now: i64) -> bool {
    if !request.stream_input || session.control_count >= H2_CONTROL_CAP - 1 {
        return false;
    }
    let producer .= slot.producer;
    let key = producer.continuation.key;
    if request.input_delivered < request.request_count {
        let end = min(request.request_count, request.input_delivered + producer.limits.pending_bytes_max);
        let event = StreamEvent.Input {
            bytes: body[request.input_delivered..end],
        };
        if stream_resume(producer, key, event, now, F) == ResumeResult.Applied {
            let amount = end - request.input_delivered;
            request.input_delivered = end;
            assert(h2_control_code(session, 8, stream.key.stream_id, amount));
            return true;
        }
    } else if stream.phase == H2StreamPhase.HalfClosedRemote && !request.input_end_delivered
        && stream_resume(producer, key, StreamEvent.InputEnd, now, F) == ResumeResult.Applied {
        request.input_end_delivered = true;
        return true;
    }
    return false;
}

fn h2_advance_stream<S, F>(slot: StreamSlot<S>&, owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey, now: i64) -> bool {
    let request .= owner.requests[key.slot];
    let stream .= owner.streams.slots[key.slot];
    let producer .= slot.producer;
    let transfer = producer.continuation.key;
    if request.response_started && !producer.committed {
        stream_commit(producer, transfer);
    }
    if request.response_sent > request.response_acked {
        let delta = request.response_sent - request.response_acked;
        if stream_acknowledge(producer, transfer, delta) != ResumeResult.Applied {
            return false;
        }
        request.response_acked = request.response_sent;
        if slot.fixed_remaining >= 0 {
            slot.fixed_remaining -= delta;
        }
    }
    if request.output_finished || (!slot.deferred && slot.fixed_remaining == 0
        && request.response_sent == request.response_count) {
        return h2_finish_stream_producer(slot, request, session, key, F);
    }
    let body = h2_request_payload(owner, key.slot);
    let input = h2_stream_input(slot, request, stream, session, body, now, F);
    if !input && !terminal(producer.continuation) && stream_pending_bytes(producer) == 0 {
        stream_resume(producer, transfer, StreamEvent.Ready, now, F);
    }
    if producer.render_error || producer.close_required {
        return false;
    }
    if slot.deferred {
        if !producer.continuation.metadata.ready {
            return !terminal(producer.continuation);
        }
        if !h2_finalize_stream_head(slot, request, session) {
            return false;
        }
    }
    let pending = stream_pending_bytes(producer);
    if request.response_count == request.response_sent && pending > 0 {
        let output = h2_response_payload(owner, key.slot);
        let start = producer.continuation.acknowledged;
        if pending > output.len || (slot.fixed_remaining >= 0 && pending > slot.fixed_remaining) {
            return false;
        }
        copy_server_bytes(output, producer.continuation.chunk[start..start + pending]);
        request.response_base = request.response_sent;
        request.response_count += pending;
    }
    if terminal(producer.continuation) && pending == 0 {
        if slot.fixed_remaining > 0 {
            return false;
        }
        return h2_finish_stream_producer(slot, request, session, key, F);
    }
    return true;
}

fn h2_finish_stream_producer<S, F>(slot: StreamSlot<S>&, request: H2RequestSlot&,
    session: H2ConnectionState&, key: H2StreamKey) -> bool {
    let producer .= slot.producer;
    if !terminal(producer.continuation) {
        stream_cancel(producer, producer.continuation.key, F);
    }
    let unread = request.request_count - request.input_delivered;
    if request.stream_input && unread > 0 && !h2_control_code(session, 8, key.stream_id, unread) {
        return false;
    }
    request.output_finished = true;
    request.stream_input = false;
    return true;
}

fn service_h2_stream_producers<R, A, S, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) {
    for index in storage.http2.requests.len {
        let slot .= driver.slots[options.connections_max + index];
        if !slot.active {
            continue;
        }
        let key = storage.http2.streams.slots[index].key;
        let transfer = slot.producer.continuation.key;
        if !h2_stream_current(storage.http2.streams, key)
            || transfer.connection_generation != key.connection_generation
            || transfer.request_generation != key.slot_generation
            || storage.http2.requests[index].cancelled {
            cancel_stream_slot(slot, F);
            continue;
        }
        let session .= storage.http2.connections[key.connection_slot];
        if !h2_advance_stream(slot, storage.http2, session, key, now, F) {
            cancel_stream_slot(slot, F);
            h2_reset_request(storage.http2, session, key.stream_id, 2, driver, storage.hooks, O);
        } else {
            h2_mark_ready(storage.http2, session, key);
        }
    }
}
