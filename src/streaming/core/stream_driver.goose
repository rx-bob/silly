namespace silly;

import src.policy.response_policy;
import src.routing.error_doc.error_doc_types;
import src.routing.reproxy.reproxy_types;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_contract;

struct StreamSlot<S> {
    prefix_generation: u64 = 0,
    prefix_request_generation: u64 = 0,
    prefix_poll_at: i64 = 0,
    active: bool = false,
    deferred: bool = false,
    retained_limits: Limits = Limits {
    },
    retained_cap: i64 = 0,
    retained_trailer_count: i64 = 0,
    terminal_bytes: i64 = 0,
    trailers_eligible: bool = false,
    retained_fields: HeaderField[..128] = [],
    retained_headers: u8[..16384] = [],
    request_method: u8[..32] = [],
    fixed_remaining: i64 = -1,
    input_enabled: bool = false,
    input_ended: bool = false,
    input_failed: bool = false,
    input_eof: bool = false,
    input_started_ms: i64 = -1,
    input_stepped: bool = false,
    start: StreamStart<S> = StreamStart<S> {
    },
    producer: StreamProducer<S> = StreamProducer<S> {
        continuation: Continuation<S> {
            key: TransferKey {
                owner: 0,
                slot: 0,
                connection_generation: 1,
                request_generation: 1,
            },
            state: default<S>(),
            ..
        },
        ..
    },
    framing: ResponseFraming = ResponseFraming.None,
    cursor: WireCursor = WireCursor {
    },
    prefix: u8[..18] = [],
    chunk_started: bool = false,
    ending: bool = false,
    compressor: StreamCompressor = StreamCompressor {
    },
}

struct StreamDriver<R, A, S> {
    lifecycle: LifecycleDriver<R,
    A>,
    slots: StreamSlot<S>[:],
    current: i64 = 0,
    error_docs: ErrorDocSlot[:],
    error_doc_active_count: i64 = 0,
    reproxies: ReproxySlot[:],
    reproxy_active_count: i64 = 0,
}

fn body_admission<R, A, S>(driver: StreamDriver<R, A, S> & , parsed: ParsedHead, cap: i64) -> BodyAdmission {
    return body_admission(driver.lifecycle.plan, parsed, cap);
}

fn resolve_response_policy<R, A, S>(driver: StreamDriver<R, A, S> & , parsed: ParsedHead,
    fields: HeaderView[:]) -> ResponsePolicyState {
        return resolve_response_policy(driver.lifecycle, parsed, fields);
    }

fn resolve_response_policy<R, A, S>(driver: StreamDriver<R, A, S> & , parsed: ParsedHead,
    fields: HeaderView[:], admission: BodyAdmission) -> ResponsePolicyState {
        return resolve_response_policy(driver.lifecycle, parsed, fields, admission);
    }

fn queue_execution<R, A, S>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    buffers: ConnectionBuffers) -> ExecutionOutcome {
        return ExecutionOutcome.Unavailable;
    }

fn driver_control_epoch<R, A, S>(driver: StreamDriver<R, A, S> & ) -> i64 {
    return 0;
}

fn permit_inline<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return true;
}

fn global_request_errors<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return global_request_errors(driver.lifecycle);
}

fn park_prefix_reply(driver: NoState&, connection: Connection&, options: ServerOptions) -> bool {
    return false;
}

fn park_prefix_reply<R>(driver: RoutePlan<R>&, connection: Connection&, options: ServerOptions) -> bool {
    return false;
}

fn park_prefix_reply<R, A>(driver: RouteDriver<R, A> & , connection: Connection&, options: ServerOptions) -> bool {
    return false;
}

fn park_prefix_reply<R, A>(driver: LifecycleDriver<R, A> & , connection: Connection&, options: ServerOptions) -> bool {
    return false;
}

fn park_prefix_reply<R, A, S>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    options: ServerOptions) -> bool {
        let slot .= driver.slots[driver.current];
        if !slot.start.prefix_pending {
            return false;
        }
        slot.prefix_generation = connection.generation;
        slot.prefix_request_generation = connection.request_generation;
        slot.prefix_poll_at = connection.turn_ms + 1;
        if connection.phase != ConnectionPhase.Executing {
            connection.execution_deadline = connection.turn_ms + options.write_timeout_ms;
        }
        connection.phase = ConnectionPhase.Executing;
        return true;
    }

fn prefix_reply_pending(driver: NoState&) -> bool {
    return false;
}

fn prefix_reply_pending<R>(driver: RoutePlan<R>&) -> bool {
    return false;
}

fn prefix_reply_pending<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return false;
}

fn prefix_reply_pending<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return false;
}

fn prefix_reply_pending<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return driver.slots[driver.current].start.prefix_pending;
}

fn prefix_lookup_current<S>(slot: StreamSlot<S>&, connection_generation: u64, request_generation: u64) -> bool {
    return slot.start.prefix_pending && slot.prefix_generation == connection_generation
        && slot.prefix_request_generation == request_generation;
}
