namespace silly;

import src.http2.session.connection;
import src.http2.session.frame_events;
import src.http2.session.response.stream_head;
import src.http2.session.responses;
import src.policy.header_rewrite.header_rewrite;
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

fn h2_arm_stream_compressor(driver: NoState&, slot_index: i64, request: const Request&) {
}

fn h2_arm_stream_compressor<R>(driver: RoutePlan<R>&, slot_index: i64, request: const Request&) {
}

fn h2_arm_stream_compressor<R, A>(driver: RouteDriver<R, A>&, slot_index: i64, request: const Request&) {
}

fn h2_arm_stream_compressor<R, A>(driver: LifecycleDriver<R, A>&, slot_index: i64, request: const Request&) {
}

fn h2_arm_stream_compressor<R, A, S>(driver: StreamDriver<R, A, S>&, slot_index: i64, request: const Request&) {
    arm_stream_compressor(driver.slots[slot_index].compressor, driver, request);
}

fn h2_activate_non_deferred_compressor(driver: NoState&, slot_index: i64, response: Response&,
    is_head: bool) -> bool {
    return true;
}

fn h2_activate_non_deferred_compressor<R>(driver: RoutePlan<R>&, slot_index: i64, response: Response&,
    is_head: bool) -> bool {
    return true;
}

fn h2_activate_non_deferred_compressor<R, A>(driver: RouteDriver<R, A>&, slot_index: i64, response: Response&,
    is_head: bool) -> bool {
    return true;
}

fn h2_activate_non_deferred_compressor<R, A>(driver: LifecycleDriver<R, A>&, slot_index: i64, response: Response&,
    is_head: bool) -> bool {
    return true;
}

fn h2_activate_non_deferred_compressor<R, A, S>(driver: StreamDriver<R, A, S>&, slot_index: i64, response: Response&,
    is_head: bool) -> bool {
    let slot .= driver.slots[slot_index];
    if !slot.start.selected || slot.start.defer_headers {
        return true;
    }
    let wire = ResponseWireOptions {
        request_method: if is_head {
            "HEAD"
        } else {
            "GET"
        },
        ..
    };
    return activate_stream_compressor(slot.compressor, response, wire, false, false) == ResponseError.None;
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
        if !slot.start.selected || !completion_metadata_fits(response) {
            return false;
        }
        slot.deferred = slot.start.defer_headers;
        slot.retained_cap = stage.header_limit;
        slot.trailers_eligible = response_trailer_eligible(response.status, stage.method);
        if slot.deferred {
            let wire = ResponseWireOptions {
                request_method: stage.method,
                ..
            };
            if retain_stream_head(slot, response, wire, stage.header_limit) != ResponseError.None {
                return false;
            }
        } else {
            var wire = ResponseWireOptions {
                request_method: stage.method,
                ..
            };
            if slot.compressor.active {
                wire.stream_length = -1;
            }
            let plan = h2_encode_timed_response(response, wire, request.header_block, request.timing, H2TimingOptions {
                peer_limit: session.settings.max_header_list_size,
                mode: request.policy.server_timing,
                cap: stage.header_limit,
                ..
            });
            request.timing_pending = plan.timing_pending;
            request.timing_head_bytes = plan.timing_head_bytes;
            request.timing_cap = stage.header_limit;
            if plan.error != ResponseError.None
                || request.header_block.len > stage.header_limit {
                    return false;
            }
            slot.trailers_eligible = plan.trailers_eligible;
            request.response_ready = true;
            request.response_header_list = plan.header_list_bytes;
            request.output_finished = plan.body_bytes == 0 && !slot.trailers_eligible;
            slot.fixed_remaining = plan.body_bytes;
        }
        var identity = Connection {
            generation: stage.key.connection_generation,
            request_generation: stage.key.slot_generation,
            slot: stage.slot,
            ..
        };
        initialize_stream_slot(slot, identity);
        slot.producer.continuation.metadata.trailer_limit_count = response.limits.header_count_max;
        slot.producer.continuation.metadata.trailer_limit_bytes = response.limits.header_bytes_max;
        if !slot.deferred && !retain_completion_metadata(slot, response) {
            return false;
        }
        owner.streams.producer_active.push(stage.key.slot);
        request.stream_output = true;
        if slot.deferred {
            request.output_finished = false;
        }
        request.stream_input = stage.input && slot.input_enabled && !request.output_finished;
        request.stream_dispatched = true;
        h2_mark_ready(owner, session, stage.key);
        return true;
    }

fn h2_producer_ready<S>(slot: StreamSlot<S>&, request: H2RequestSlot&, stream: H2StreamSlot&, now: i64) -> bool {
    let producer .= slot.producer;
    if request.output_finished || request.response_sent > request.response_acked
        || (request.response_started && !producer.committed) {
            return true;
    }
    let pending = stream_pending_bytes(producer);
    if request.stream_input && (pending == 0 || producer.duplex)
        && ((request.input_delivered < request.request_count
        && stream_event_ready(producer, StreamEvent.Input {
            bytes: "",
        }, now))
        || (stream.phase == H2StreamPhase.HalfClosedRemote && !request.input_end_delivered
        && stream_event_ready(producer, StreamEvent.InputEnd, now))) {
            return true;
        }
    if slot.compressor.active && request.response_sent == request.response_count
        && (slot.compressor.out_sent < slot.compressor.out_len
            || slot.compressor.more_output
            || (terminal(producer.continuation) && !slot.compressor.finished)) {
        return true;
    }
    return request.response_sent == request.response_count
        && (pending > 0 || terminal(producer.continuation) || stream_wait_ms(producer, now) == 0);
}

fn h2_stream_poll<R, A, S>(storage: ServerStorage&, options: ServerOptions, driver: StreamDriver<R, A, S> & ,
    now: i64) -> i64 {
        var timeout: i64 = options.poll_timeout_ms;
        for index in storage.http2.streams.producer_active {
            let slot .= driver.slots[options.connections_max + index];
            let request .= storage.http2.requests[index];
            let stream = storage.http2.streams.slots[index];
            if slot.start.prefix_pending {
                if stream.phase == H2StreamPhase.Free || request.cancelled {
                    return 0;
                }
                timeout = min(timeout, max(0, slot.prefix_poll_at - now));
                continue;
            }
            if slot.active && (stream.phase == H2StreamPhase.Free || request.cancelled) {
                return 0;
            }
            if !slot.active {
                continue;
            }
            if h2_producer_ready(slot, request, stream, now) {
                return 0;
            }
            if request.response_sent == request.response_count && !request.output_finished {
                timeout = min(timeout, stream_wait_ms(slot.producer, now));
            }
        }
        return timeout;
    }

fn h2_stream_server_timer<R, A, S>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , connection_index: i64) -> bool {
        if !storage.connections[connection_index].h2_active {
            return false;
        }
        let session .= storage.http2.connections[connection_index];
        for key in session.live_keys {
            let index = key.slot;
            let stream .= storage.http2.streams.slots[index];
            let request .= storage.http2.requests[index];
            if stream.phase == H2StreamPhase.Free || request.cancelled
                || stream.key.connection_slot != connection_index {
                    continue;
            }
            // A producer timer does not own the wait if it also needs input or
            // flow-control credit from the peer.
            if request.response_sent < request.response_count
                || request.response_sent > request.response_acked
                || (request.stream_input && stream.phase != H2StreamPhase.HalfClosedRemote
                && request.input_delivered >= request.request_count) {
                    continue;
            }
            let slot .= driver.slots[options.connections_max + index];
            if slot.start.prefix_pending {
                return true;
            }
            if !slot.active || terminal(slot.producer.continuation) {
                continue;
            }
            match slot.producer.continuation.wake {
                After _ => {
                    return true;
                },
                _ => {
                },
            }
        }
        return false;
    }

struct H2StreamInputTurn {
    now: i64,
    offer: InformationalOffer?,
}

fn h2_stream_input<S, F>(slot: StreamSlot<S>&, request: H2RequestSlot&, stream: H2StreamSlot&,
    session: H2ConnectionState&, body: u8[:], turn: H2StreamInputTurn) -> bool {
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
            if stream_resume(producer, key, event, turn.now, turn.offer, F) == ResumeResult.Applied {
                request.input_delivered = end;
                h2_update_stream_credit(session, stream, request);
                return true;
            }
        } else if stream.phase == H2StreamPhase.HalfClosedRemote && !request.input_end_delivered
            && stream_resume(producer, key, StreamEvent.InputEnd, turn.now, turn.offer, F) == ResumeResult.Applied {
                request.input_end_delivered = true;
                h2_release_streaming_permit(session, request);
                return true;
        }
        return false;
    }

struct H2StreamAdvance {
    now: i64,
    configured_fields: const HeaderField[:],
    configured_bytes: const u8[:],
    rewrite_early: HeaderRewriteProgram,
    response_policy: ResponsePolicyState,
}

fn h2_acknowledge_stream<S>(slot: StreamSlot<S>&, request: H2RequestSlot&) -> bool {
    let producer .= slot.producer;
    let transfer = producer.continuation.key;
    if request.response_started && !producer.committed {
        stream_commit(producer, transfer);
    }
    if request.response_sent > request.response_acked {
        let delta = request.response_sent - request.response_acked;
        if slot.compressor.active {
            slot.compressor.out_sent += delta;
            if slot.compressor.out_sent >= slot.compressor.out_len {
                slot.compressor.out_len = 0;
                slot.compressor.out_sent = 0;
            }
            request.response_acked = request.response_sent;
        } else {
            if stream_acknowledge(producer, transfer, delta) != ResumeResult.Applied {
                return false;
            }
            request.response_acked = request.response_sent;
            if slot.fixed_remaining >= 0 {
                slot.fixed_remaining -= delta;
            }
        }
    }
    return true;
}

fn h2_advance_stream<S, F>(slot: StreamSlot<S>&, owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey, advance: H2StreamAdvance, hooks: HookState&) -> bool {
        let request .= owner.requests[key.slot];
        let stream .= owner.streams.slots[key.slot];
        let producer .= slot.producer;
        let transfer = producer.continuation.key;
        if !h2_acknowledge_stream(slot, request) {
            return false;
        }
        if request.output_finished || (!slot.deferred && slot.fixed_remaining == 0 && !slot.trailers_eligible
            && request.response_sent == request.response_count) {
                return h2_finish_stream_producer(slot, request, session, key, hooks, F);
        }
        let body = h2_request_payload(owner, key.slot);
        var offer = InformationalOffer {
            state: request.informational,
            bytes: h2_informational_payload(owner, key.slot),
            configured_fields: advance.configured_fields,
            configured_bytes: advance.configured_bytes,
            rewrite_early: advance.rewrite_early,
        };
        offer.state.peer_limit = session.settings.max_header_list_size;
        let pending: InformationalOffer? = if slot.deferred {
            offer
        } else {
            null
        };
        let input = h2_stream_input(slot, request, stream, session, body, H2StreamInputTurn {
            now: advance.now,
            offer: pending,
        }, F);
        if !input && !terminal(producer.continuation) && stream_pending_bytes(producer) == 0 {
            stream_resume(producer, transfer, StreamEvent.Ready, advance.now, pending, F);
        }
        if producer.render_error || producer.close_required {
            return false;
        }
        if slot.deferred {
            if !producer.continuation.metadata.ready {
                return !terminal(producer.continuation);
            }
            if !h2_finalize_stream_head(slot, request, session, owner, advance.response_policy) {
                return false;
            }
        }
        if slot.compressor.active {
            if request.response_count == request.response_sent {
                if slot.compressor.out_sent == slot.compressor.out_len && !slot.compressor.finished {
                    if stream_pending_bytes(producer) > 0 {
                        let state .= producer.continuation;
                        let step = step_stream_compressor_input(
                            slot.compressor, state.chunk[..state.produced], false);
                        if !step.ok {
                            return false;
                        }
                        if step.chunk_fully_consumed
                            && stream_acknowledge(producer, state.key, state.produced) != ResumeResult.Applied {
                            return false;
                        }
                    } else if producer.continuation.phase == ContinuationPhase.Completed {
                        if !step_stream_compressor_finish(slot.compressor) {
                            return false;
                        }
                    }
                }
                if slot.compressor.out_len > slot.compressor.out_sent {
                    let avail = slot.compressor.out_len - slot.compressor.out_sent;
                    let output = h2_response_payload(owner, key.slot);
                    if avail > output.len {
                        return false;
                    }
                    copy_server_bytes(output,
                        slot.compressor.out_buf[slot.compressor.out_sent..slot.compressor.out_len]);
                    request.response_base = request.response_sent;
                    request.response_count += avail;
                }
            }
            if terminal(producer.continuation) && stream_pending_bytes(producer) == 0
                && ((slot.compressor.finished && slot.compressor.out_sent == slot.compressor.out_len
                    && request.response_sent == request.response_count)
                    || producer.continuation.phase != ContinuationPhase.Completed) {
                return h2_finish_stream_producer(slot, request, session, key, hooks, F);
            }
            return true;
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
            return h2_finish_stream_producer(slot, request, session, key, hooks, F);
        }
        return true;
    }

fn h2_finish_stream_producer<S, F>(slot: StreamSlot<S>&, request: H2RequestSlot&,
    session: H2ConnectionState&, key: H2StreamKey, hooks: HookState&) -> bool {
        let producer .= slot.producer;
        if !terminal(producer.continuation) {
            stream_cancel(producer, producer.continuation.key, F);
        }
        if request.stream_input {
            request.discard_body = true;
            h2_release_streaming_permit(session, request);
        }
        let metadata .= producer.continuation.metadata;
        if key.slot >= 0 && key.slot < hooks.h2_access_telemetry.len
            && ((request.access_selection.fields & ACCESS_CAP_PROXY_ANY) != 0
            || status_prometheus_active(hooks.status_source)) {
                hooks.h2_access_telemetry[key.slot].proxy = metadata.proxy_telemetry;
        }
        if request.timing_pending && request.timing.len > 0 {
            request.timing[0].proxy = metadata.proxy_timing_completed;
            request.timing_suppressed = metadata.header_fields.len + (if request.timing_head_bytes > 0 {
                1
            } else {
                0
            })
                >= metadata.trailer_limit_count
                || TIMING_TRAILER_RESERVE > metadata.trailer_limit_bytes
                - metadata.header_bytes.len - request.timing_head_bytes;
        }
        if slot.trailers_eligible && metadata.trailer_count > 0 {
            let before = request.header_block.len;
            let size = h2_append_trailer_block(request.header_block,
                metadata.header_fields[metadata.header_fields.len - metadata.trailer_count..],
                metadata.header_bytes, session.settings.max_header_list_size);
            if size < 0 || request.header_block.len > slot.retained_cap {
                return false;
            }
            request.terminal_bytes = request.header_block.len - before;
            request.terminal_header_list = size;
        }
        close_stream_compressor(slot.compressor);
        request.output_finished = true;
        if request.timing_pending && !request.timing_suppressed && request.timing.len > 0 && request.header_started
            && request.header_sent >= request.header_block.len - request.terminal_bytes
            && request.response_sent == request.response_count
            && (h2_offer_empty(session.offer) || !h2_stream_key_equal(session.offer.stream, key))
            && request.timing[0].terminal_ms < 0 {
                request.timing[0].terminal_ms = timing_clock();
        }
        request.stream_input = false;
        return true;
    }

fn h2_remove_producer(owner: H2StreamOwner&, index: i64) {
    for offset in owner.producer_active.len {
        if owner.producer_active[offset] == index {
            for next in offset + 1..owner.producer_active.len {
                owner.producer_active[next - 1] = owner.producer_active[next];
            }
            owner.producer_active.resize(owner.producer_active.len - 1, 0);
            if owner.slots[index].phase == H2StreamPhase.Free {
                h2_stream_owner_recycle(owner, index);
            }
            return;
        }
    }
}

fn service_h2_stream_producers<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) {
        let active = storage.http2.streams.producer_active;
        for index in active {
            let slot .= driver.slots[options.connections_max + index];
            if slot.start.prefix_pending {
                service_h2_pending_prefix(storage, options, driver, index, now, H, F, O);
                continue;
            }
            if !slot.active {
                h2_remove_producer(storage.http2.streams, index);
                continue;
            }
            let key = storage.http2.streams.slots[index].key;
            let transfer = slot.producer.continuation.key;
            if !h2_stream_current(storage.http2.streams, key)
                || transfer.connection_generation != key.connection_generation
                || transfer.request_generation != key.slot_generation
                || storage.http2.requests[index].cancelled {
                    cancel_stream_slot(slot, F);
                    h2_remove_producer(storage.http2.streams, index);
                    continue;
            }
            let request .= storage.http2.requests[index];
            if !h2_producer_ready(slot, request, storage.http2.streams.slots[index], now) {
                continue;
            }
            let session .= storage.http2.connections[key.connection_slot];
            let server_timer_before = h2_stream_after_timer(slot);
            if !h2_advance_stream(slot, storage.http2, session, key, H2StreamAdvance {
                now: now,
                configured_fields: driver.lifecycle.plan.early_fields,
                configured_bytes: driver.lifecycle.plan.bytes,
                rewrite_early: header_rewrite_program(driver.lifecycle.plan, request.rewrite_leaf,
                    HeaderRewritePhase.Early),
                response_policy: full_response_policy(request.policy, driver.lifecycle.plan, request.rewrite_leaf),
            }, storage.hooks, F) {
                let before_final = slot.deferred && !request.response_started && !request.header_started;
                cancel_stream_slot(slot, F);
                h2_remove_producer(storage.http2.streams, index);
                if before_final {
                    request.stream_output = false;
                    close_stream_compressor(slot.compressor);
        request.output_finished = true;
                    request.discard_body = true;
                    h2_release_streaming_permit(session, request);
                    if h2_minimal_error(storage.http2, session, key, options, 500) {
                        h2_update_stream_credit(session, storage.http2.streams.slots[index], request);
                        continue;
                    }
                }
                h2_reset_request(storage.http2, session, key.stream_id, 2, driver, storage.hooks, O);
            } else {
                if server_timer_before && !h2_stream_after_timer(slot)
                    && !terminal(slot.producer.continuation) {
                        storage.connections[key.connection_slot].active_ms = now;
                }
                if storage.http2.requests[key.slot].output_finished {
                    cancel_stream_slot(slot, F);
                    h2_remove_producer(storage.http2.streams, index);
                }
                h2_update_stream_credit(session, storage.http2.streams.slots[key.slot],
                    storage.http2.requests[key.slot]);
                h2_mark_ready(storage.http2, session, key);
            }
        }
    }
