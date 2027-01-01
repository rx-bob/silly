namespace silly;

import std;

import src.http3.session.options;
import src.policy.throttle_response.throttle_h1;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_driver;
import src.streaming.metadata.stream_metadata;

fn stage_application_reply(driver: NoState&, connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, wire_options: ResponseWireOptions, cap: i64) -> ResponseError {
        return stage_reply(connection, buffers, response, wire_options, cap);
    }

fn stage_application_reply<R>(driver: RoutePlan<R>&, connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, wire_options: ResponseWireOptions, cap: i64) -> ResponseError {
        return stage_reply(connection, buffers, response, wire_options, cap);
    }

fn stage_application_reply<R, A>(driver: RouteDriver<R, A> & , connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, wire_options: ResponseWireOptions, cap: i64) -> ResponseError {
        return stage_reply(connection, buffers, response, wire_options, cap);
    }

fn stage_application_reply<R, A>(driver: LifecycleDriver<R, A> & , connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, wire_options: ResponseWireOptions, cap: i64) -> ResponseError {
        return stage_reply(connection, buffers, response, wire_options, cap);
    }

fn stage_application_reply<R, A, S>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    buffers: ConnectionBuffers, response: Response&, wire_options: ResponseWireOptions, cap: i64) -> ResponseError {
        let http3_config = wire_options.http3_config;
        let slot .= driver.slots[driver.current];
        if response.mode == ResponseBodyMode.Stream && !slot.start.selected {
            return ResponseError.InvalidState;
        }
        if response.mode != ResponseBodyMode.Stream {
            var buffered_wire = wire_options;
            if connection.streamed_input && connection.reader.status != BodyStatus.Complete {
                buffered_wire.close = true;
            }
            return stage_reply(connection, buffers, response, buffered_wire, cap);
        }
        if !completion_metadata_fits(response) {
            return ResponseError.HeaderBytesLimit;
        }
        var wire: u8[>..] = [];
        var stream_wire = wire_options;
        if connection.streamed_input && connection.reader.status != BodyStatus.Complete
            && (!slot.start.input || wire_options.request_method == "HEAD" || response.status == 204
            || response.status == 205 || response.status == 304) {
                stream_wire.close = true;
        }
        var plan = ResponseWirePlan {
            close: stream_wire.close,
            ..
        };
        if http3_config != 0 && connection.tls_session != 0 {
            var alt_val: u8[>..] = [];
            if http3::http3_alt_svc_header_value(http3::http3_config_from_handle(http3_config), alt_val) {
                let _ = add_header(response, "Alt-Svc", alt_val);
            }
        }
        slot.deferred = slot.start.defer_headers;
        if slot.deferred {
            plan.error = retain_stream_head(slot, response, stream_wire, min(cap, buffers.head.len));
        } else {
            if slot.compressor.active {
                stream_wire.stream_length = -1;
            }
            h1_apply_response_throttle(connection, buffers, response, stream_wire.request_method, connection.turn_ms);
            plan = prepare_timed_h1_head(wire, response, stream_wire, min(cap, buffers.head.len), connection);
        }
        if plan.error != ResponseError.None {
            close_stream_compressor(slot.compressor);
            return plan.error;
        }
        if !slot.deferred && http3_config != 0 {
            let cfg = http3::http3_config_from_handle(http3_config);
            let _ = append_h1_alt_svc_if_enabled(wire, cfg, connection.tls_session != 0);
        }
        copy_server_bytes(buffers.head, wire);
        return finish_stream_stage(slot, connection, buffers, response, plan, wire.len);
    }

fn finish_stream_stage<S>(slot: StreamSlot<S>&, connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, plan: ResponseWirePlan, head_len: i64) -> ResponseError {
        initialize_stream_slot(slot, connection);
        slot.producer.continuation.metadata.trailer_limit_count = response.limits.header_count_max;
        slot.producer.continuation.metadata.trailer_limit_bytes = response.limits.header_bytes_max;
        if !slot.deferred && !retain_completion_metadata(slot, response) {
            close_stream_compressor(slot.compressor);
            return ResponseError.HeaderBytesLimit;
        }
        slot.framing = plan.framing;
        slot.fixed_remaining = if slot.deferred || slot.compressor.active {
            -1
        } else {
            plan.body_bytes
        };
        connection.close_after_reply = plan.close;
        connection.head_bytes = head_len;
        if !slot.deferred {
            capture_http1_response_head_telemetry(buffers.hooks, connection, response, head_len);
        }
        connection.body_bytes = 0;
        connection.head_sent = 0;
        connection.body_sent = 0;
        connection.phase = ConnectionPhase.Writing;
        return ResponseError.None;
    }

fn initialize_stream_slot<S>(slot: StreamSlot<S>&, connection: Connection&) {
    slot.producer = StreamProducer<S> {
        continuation: Continuation<S> {
            key: TransferKey {
                owner: 0,
                slot: connection.slot,
                connection_generation: connection.generation,
                request_generation: connection.request_generation,
            },
            state: slot.start.state,
            ..
        },
        limits: StreamLimits {
            pending_bytes_max: slot.start.pending_bytes_max
        },
        duplex: slot.start.duplex,
        ..
    };
    slot.input_enabled = slot.start.input;
    slot.input_ended = false;
    slot.input_failed = false;
    slot.input_eof = false;
    slot.input_started_ms = -1;
    slot.start.selected = false;
    slot.active = true;
    slot.cursor = WireCursor {
    };
    slot.prefix.clear();
    slot.chunk_started = false;
    slot.ending = false;
    slot.terminal_bytes = 0;

}

fn driver_streaming(driver: NoState&) -> bool {
    return false;
}

fn driver_streaming<R>(driver: RoutePlan<R>&) -> bool {
    return false;
}

fn driver_streaming<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return false;
}

fn driver_streaming<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return false;
}

fn driver_streaming<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return true;
}

fn arm_driver_stream_compressor(driver: NoState&, request: const Request&) {
}

fn arm_driver_stream_compressor<R>(driver: RoutePlan<R>&, request: const Request&) {
}

fn arm_driver_stream_compressor<R, A>(driver: RouteDriver<R, A> & , request: const Request&) {
}

fn arm_driver_stream_compressor<R, A>(driver: LifecycleDriver<R, A> & , request: const Request&) {
}

fn arm_driver_stream_compressor<R, A, S>(driver: StreamDriver<R, A, S> & , request: const Request&) {
    arm_stream_compressor(driver.slots[driver.current].compressor, driver, request);
}

fn activate_driver_stream_compressor(driver: NoState&, request: const Request&,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn activate_driver_stream_compressor<R>(driver: RoutePlan<R>&, request: const Request&,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn activate_driver_stream_compressor<R, A>(driver: RouteDriver<R, A> & , request: const Request&,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn activate_driver_stream_compressor<R, A>(driver: LifecycleDriver<R, A> & , request: const Request&,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn activate_driver_stream_compressor<R, A, S>(driver: StreamDriver<R, A, S> & , request: const Request&,
    response: Response&) -> ResponseError {
        return activate_stream_compressor_with(
            driver.slots[driver.current].compressor, response, request.method, -1, false, false);
    }

fn identity_deferred(driver: NoState&, response: Response&) -> bool {
    return false;
}

fn identity_deferred<R>(driver: RoutePlan<R>&, response: Response&) -> bool {
    return false;
}

fn identity_deferred<R, A>(driver: RouteDriver<R, A> & , response: Response&) -> bool {
    return false;
}

fn identity_deferred<R, A>(driver: LifecycleDriver<R, A> & , response: Response&) -> bool {
    return false;
}

fn identity_deferred<R, A, S>(driver: StreamDriver<R, A, S> & , response: Response&) -> bool {
    return response.mode == ResponseBodyMode.Stream && driver.slots[driver.current].start.defer_headers;
}
