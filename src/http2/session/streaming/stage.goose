namespace silly;

import src.http2.session.connection;
import src.http2.session.frame_events;
import src.http2.session.responses;
import src.streaming.core.stream;
import src.streaming.core.stream_driver;
import src.streaming.metadata.stream_metadata;
import src.streaming.stream_flow.stream_stage;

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

fn h2_arm_stream_compressor<R, A>(driver: RouteDriver<R, A> & , slot_index: i64, request: const Request&) {
}

fn h2_arm_stream_compressor<R, A>(driver: LifecycleDriver<R, A> & , slot_index: i64, request: const Request&) {
}

fn h2_arm_stream_compressor<R, A, S>(driver: StreamDriver<R, A, S> & , slot_index: i64, request: const Request&) {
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

fn h2_activate_non_deferred_compressor<R, A>(driver: RouteDriver<R, A> & , slot_index: i64, response: Response&,
    is_head: bool) -> bool {
        return true;
    }

fn h2_activate_non_deferred_compressor<R, A>(driver: LifecycleDriver<R, A> & , slot_index: i64, response: Response&,
    is_head: bool) -> bool {
        return true;
    }

fn h2_activate_non_deferred_compressor<R, A, S>(driver: StreamDriver<R, A, S> & , slot_index: i64, response: Response&,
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
