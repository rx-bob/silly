namespace silly;

import src.streaming.core.stream_contract;
import src.streaming.metadata.stream_metadata_types;

let CONTINUATION_CHUNK_BYTES = 4096;

enum ContinuationPhase {
    Ready,
    Pending,
    Waiting,
    Completed,
    Cancelled,
    Failed,
}

enum ResumeResult {
    Applied,
    Stale,
    Pending,
    Terminal,
    Invalid,
    Waiting,
}

struct Continuation<S> {
    key: TransferKey,
    state: S,
    phase: ContinuationPhase = ContinuationPhase.Ready,
    wake: Wake = Wake.Ready,
    error: StreamError = StreamError.InvalidStep,
    flush: bool = false,
    metadata: StreamMetadata = StreamMetadata {
    },
    failure: StreamFailureResponse = StreamFailureResponse {
    },
    failure_enabled: bool = true,
    chunk_capacity: i64 = CONTINUATION_CHUNK_BYTES,
    produced: i64 = 0,
    acknowledged: i64 = 0,
    terminal_count: i64 = 0,
    chunk: u8[CONTINUATION_CHUNK_BYTES] = [0; CONTINUATION_CHUNK_BYTES],
}

fn terminal<S>(slot: Continuation<S>&) -> bool {
    return slot.phase == ContinuationPhase.Completed || slot.phase == ContinuationPhase.Cancelled
        || slot.phase == ContinuationPhase.Failed;
}

fn resume<S, F>(slot: Continuation<S>&, key: TransferKey, event: StreamEvent,
    informational_offer: InformationalOffer? = null) -> ResumeResult {
    if !valid_transfer_key(key) || !key_equal(slot.key, key) {
        return ResumeResult.Stale;
    }
    if terminal(slot) {
        return ResumeResult.Terminal;
    }
    match event {
        Cancelled => {
            return cancel_continuation(slot, key, F);
        },
        _ => {
        },
    }
    if slot.phase == ContinuationPhase.Pending {
        return ResumeResult.Pending;
    }
    if slot.chunk_capacity <= 0 || slot.chunk_capacity > CONTINUATION_CHUNK_BYTES {
        let result = fail_continuation(slot);
        notify_cancelled(slot, F);
        return result;
    }
    slot.failure.selected = false;
    var writer = ChunkWriter {
        bytes: slot.chunk[..slot.chunk_capacity],
        metadata: slot.metadata,
        failure: if slot.failure_enabled {
            slot.failure
        } else {
            null
        },
        informational_offer: informational_offer,
        ..
    };
    let step = F(slot.state, event, writer);
    let result = if writer.trailer_failed || (writer.trailer_added && (step != StreamStep.Done || writer.used != 0)) {
        fail_continuation(slot)
    } else {
        apply_step(slot, step, writer.used)
    };
    if slot.phase != ContinuationPhase.Failed {
        slot.failure.selected = false;
    }
    if slot.phase == ContinuationPhase.Failed {
        clear_completion_trailers(slot.metadata);
        notify_cancelled(slot, F);
    }
    return result;
}

fn resume_pending<S, F>(slot: Continuation<S>&, event: StreamEvent,
    informational_offer: InformationalOffer? = null) -> ResumeResult {
    var bytes: u8[0] = [];
    slot.failure.selected = false;
    var writer = ChunkWriter {
        bytes: bytes,
        failure: if slot.failure_enabled {
            slot.failure
        } else {
            null
        },
        informational_offer: informational_offer,
        ..
    };
    let step = F(slot.state, event, writer);
    match step {
        Wait wait => {
            if writer.used == 0 && !writer.trailer_failed && valid_wake(wait.wake) {
                slot.failure.selected = false;
                slot.wake = wait.wake;
                return ResumeResult.Applied;
            }
        },
        Failed failure => {
            slot.error = failure.reason;
            slot.phase = ContinuationPhase.Failed;
            slot.terminal_count += 1;
            clear_completion_trailers(slot.metadata);
            notify_cancelled(slot, F);
            return ResumeResult.Applied;
        },
        _ => {
        },
    }
    let result = fail_continuation(slot);
    notify_cancelled(slot, F);
    return result;
}

fn apply_step<S>(slot: Continuation<S>&, step: StreamStep, produced: i64) -> ResumeResult {
    match step {
        Chunk chunk => {
            if produced <= 0 || produced > slot.chunk_capacity || !valid_wake(chunk.next) {
                return fail_continuation(slot);
            }
            slot.produced = produced;
            slot.acknowledged = 0;
            slot.flush = chunk.flush;
            slot.wake = chunk.next;
            slot.phase = ContinuationPhase.Pending;
        },
        Wait wait => {
            if produced != 0 || !valid_wake(wait.wake) {
                return fail_continuation(slot);
            }
            slot.wake = wait.wake;
            slot.phase = ContinuationPhase.Waiting;
        },
        Done => {
            if produced != 0 {
                return fail_continuation(slot);
            }
            slot.phase = ContinuationPhase.Completed;
            slot.terminal_count += 1;
        },
        Failed failure => {
            slot.error = failure.reason;
            slot.phase = ContinuationPhase.Failed;
            slot.terminal_count += 1;
        },
    }
    return ResumeResult.Applied;
}

fn acknowledge<S>(slot: Continuation<S>&, key: TransferKey, count: i64) -> ResumeResult {
    if !valid_transfer_key(key) || !key_equal(slot.key, key) {
        return ResumeResult.Stale;
    }
    if terminal(slot) {
        return ResumeResult.Terminal;
    }
    if slot.phase != ContinuationPhase.Pending || count < 0 || count > slot.produced - slot.acknowledged {
        return ResumeResult.Invalid;
    }
    slot.acknowledged += count;
    if slot.acknowledged == slot.produced {
        slot.phase = ContinuationPhase.Waiting;
    }
    return ResumeResult.Applied;
}

fn cancel_continuation<S, F>(slot: Continuation<S>&, key: TransferKey) -> ResumeResult {
    if !valid_transfer_key(key) || !key_equal(slot.key, key) {
        return ResumeResult.Stale;
    }
    if terminal(slot) {
        return ResumeResult.Terminal;
    }

    clear_completion_trailers(slot.metadata);
    slot.phase = ContinuationPhase.Cancelled;
    slot.error = StreamError.Cancelled;
    slot.terminal_count += 1;
    notify_cancelled(slot, F);
    return ResumeResult.Applied;
}

fn notify_cancelled<S, F>(slot: Continuation<S>&) {
    var bytes: u8[0] = [];
    var writer = ChunkWriter {
        bytes: bytes,
        ..
    };
    F(slot.state, StreamEvent.Cancelled, writer);
}

fn fail_continuation<S>(slot: Continuation<S>&) -> ResumeResult {
    slot.failure.selected = false;
    clear_completion_trailers(slot.metadata);
    slot.error = StreamError.InvalidStep;
    slot.phase = ContinuationPhase.Failed;
    slot.terminal_count += 1;
    return ResumeResult.Invalid;
}

fn clear_completion_trailers(metadata: StreamMetadata&) {
    if metadata.trailer_count != 0 {
        metadata.trailer_count = 0;
        metadata.header_fields.clear();
        metadata.header_bytes.clear();
    }
}
