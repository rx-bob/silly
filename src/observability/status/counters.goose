namespace silly;

import std;

import src.observability.status.durations;
import src.observability.status.options;
import src.observability.status.types;

fn status_transfer(hooks: HookState&, outcome: TransferOutcome) {
    let source = hooks.status_source;
    guard source else {
        return;
    }
    if (source.modules & STATUS_EVENTS) == 0 {
        return;
    }
    if outcome == TransferOutcome.Delivered {
        source.counters.delivered = status_add(source.counters.delivered, 1);
    } else {
        source.counters.cancelled = status_add(source.counters.cancelled, 1);
    }
}

fn status_tls(hooks: HookState&, connection: Connection&) {
    let source = hooks.status_source;
    guard source else {
        return;
    }
    if (source.modules & STATUS_SSL) != 0 {
        if connection.phase == ConnectionPhase.Free {
            source.counters.failed = status_add(source.counters.failed, 1);
        } else if connection.phase != ConnectionPhase.Handshake {
            if connection.tls_protocol == silly_transport::TLS_PROTOCOL_HTTP2 {
                source.counters.h2_selected = status_add(source.counters.h2_selected, 1);
            } else {
                source.counters.h1_selected = status_add(source.counters.h1_selected, 1);
            }
        }
    }
    if source.duration_stats && connection.phase != ConnectionPhase.Free
        && connection.phase != ConnectionPhase.Handshake {
        status_histogram_add(source.durations[6], status_age(status_duration_clock(source), connection.accepted_ms));
    }
}

fn status_refuse(hooks: HookState&) {
    let source = hooks.status_source;
    guard source else {
        return;
    }
    if (source.modules & STATUS_EVENTS) != 0 {
        source.counters.refused = status_add(source.counters.refused, 1);
    }
}

fn status_clock() -> i64 {
    let clock = silly_transport::monotonic_ms();
    return if clock.status == silly_transport::IoStatus.Ready {
        clock.count
    } else {
        -1
    };
}

fn status_duration_clock(source: StatusSource&) -> i64 {
    source.work.duration_clocks = status_add(source.work.duration_clocks, 1);
    return status_clock();
}

fn status_timing_begin(source: StatusSource?, slot: i64, h2: bool, generation: u64, request: u64, stamp: i64 = -1) {
    guard source else {
        return;
    }
    if !source.duration_stats && (source.modules & STATUS_REQUESTS) == 0 {
        return;
    }
    let timing = if h2 {
        source.h2_timing
    } else {
        source.h1_timing
    };
    if slot < 0 || slot >= timing.len {
        return;
    }
    timing[slot] = StatusTiming {
        generation: generation,
        request: request,
        start: if source.duration_stats {
            if stamp >= 0 {
                stamp
            } else {
                status_duration_clock(source)
            }
        } else {
            source.now
        },
        ..
    };
    let phases = if h2 {
        source.h2_phases
    } else {
        source.h1_phases
    };
    if source.duration_stats && slot < phases.len {
        phases[slot] = StatusPhaseTimes {
        };
    }
}

struct StatusPhaseSample {
    phase: i64,
    stamp: i64 = -1,
}

fn status_h1_phase(source: StatusSource?, connection: Connection&, sample: StatusPhaseSample) {
    status_timing_phase(source, connection.slot, false, connection.generation, connection.request_generation, sample);
}

fn status_h2_phase(source: StatusSource?, key: H2StreamKey, sample: StatusPhaseSample) {
    status_timing_phase(source, key.slot, true, key.slot_generation, key.stream_id as u64, sample);
}

fn status_timing_phase(source: StatusSource?, slot: i64, h2: bool, generation: u64,
    request: u64, sample: StatusPhaseSample) {
    let phase = sample.phase;
    let stamp = sample.stamp;
    guard source else {
        return;
    }
    if !source.duration_stats {
        return;
    }
    let timing = if h2 {
        source.h2_timing
    } else {
        source.h1_timing
    };
    if slot < 0 || slot >= timing.len {
        return;
    }
    let time .= timing[slot];
    if time.generation != generation || time.request != request || time.start < 0 {
        return;
    }
    let phases = if h2 {
        source.h2_phases
    } else {
        source.h1_phases
    };
    if slot >= phases.len {
        return;
    }
    let boundaries .= phases[slot];
    if phase == 1 && boundaries.head < 0 {
        boundaries.head = if stamp >= 0 {
            stamp
        } else {
            status_duration_clock(source)
        };
    } else if phase == 2 && boundaries.body < 0 {
        boundaries.body = if stamp >= 0 {
            stamp
        } else {
            status_duration_clock(source)
        };
    } else if phase == 3 && boundaries.processing < 0 {
        boundaries.processing = status_duration_clock(source);
    } else if phase == 4 && boundaries.response < 0 {
        boundaries.response = status_duration_clock(source);
    } else if phase == 5 && boundaries.response_end < 0 {
        boundaries.response_end = status_duration_clock(source);
    }
}

fn status_timing_finish(source: StatusSource?, slot: i64, h2: bool, generation: u64,
    request: u64, outcome: TransferOutcome) {
    guard source else {
        return;
    }
    if !source.duration_stats && (source.modules & STATUS_REQUESTS) == 0 {
        return;
    }
    let timing = if h2 {
        source.h2_timing
    } else {
        source.h1_timing
    };
    if slot < 0 || slot >= timing.len {
        return;
    }
    let time .= timing[slot];
    if time.generation != generation || time.request != request || time.start < 0 {
        return;
    }
    if source.duration_stats && outcome == TransferOutcome.Delivered {
        let end = status_duration_clock(source);
        status_histogram_add(source.durations[0], status_age(end, time.start));
        let phases = if h2 {
            source.h2_phases
        } else {
            source.h1_phases
        };
        if slot < phases.len {
            let boundaries .= phases[slot];
            status_histogram_add(source.durations[1], status_age(boundaries.head, time.start));
            status_histogram_add(source.durations[2], status_age(boundaries.body, boundaries.head));
            status_histogram_add(source.durations[3], status_age(boundaries.body, time.start));
            status_histogram_add(source.durations[4], status_age(boundaries.response, boundaries.processing));
            let response_end = if !h2 {
                end
            } else {
                boundaries.response_end
            };
            status_histogram_add(source.durations[5], status_age(response_end, boundaries.response));
        }
    }
    time = StatusTiming {
    };
}

fn status_generated(source: StatusSource?, code: i32) {
    guard source else {
        return;
    }
    if (source.modules & STATUS_EVENTS) != 0 && code >= 400 {
        source.counters.generated_errors = status_add(source.counters.generated_errors, 1);
        if code >= 500 {
            source.counters.generated_server_errors = status_add(source.counters.generated_server_errors, 1);
        } else {
            source.counters.generated_client_errors = status_add(source.counters.generated_client_errors, 1);
        }
    }
}

fn status_h2_reset(source: StatusSource?) {
    guard source else {
        return;
    }
    if (source.modules & STATUS_EVENTS) != 0 {
        source.counters.generated_errors = status_add(source.counters.generated_errors, 1);
        source.counters.generated_h2_resets = status_add(source.counters.generated_h2_resets, 1);
    }
}

fn status_failed_handshake(source: StatusSource?) {
    guard source else {
        return;
    }
    if (source.modules & STATUS_SSL) != 0 {
        source.counters.failed = status_add(source.counters.failed, 1);
    }
}

fn status_peer_cancel(source: StatusSource?) {
    guard source else {
        return;
    }
    if (source.modules & STATUS_EVENTS) != 0 {
        source.counters.peer_cancelled = status_add(source.counters.peer_cancelled, 1);
    }
}

fn status_request_age(source: StatusSource&, slot: i64, h2: bool, generation: u64, request: u64, now: i64) -> i64 {
    let timing = if h2 {
        source.h2_timing
    } else {
        source.h1_timing
    };
    if slot < 0 || slot >= timing.len {
        return -1;
    }
    let time .= timing[slot];
    if time.generation != generation || time.request != request {
        return -1;
    }
    return status_age(now, time.start);
}

fn status_h2_from_header(source: StatusSource?, connection: Connection&, key: H2StreamKey, upgrade: bool = false) {
    guard source else {
        return;
    }
    if !source.duration_stats && (source.modules & STATUS_REQUESTS) == 0 {
        return;
    }
    if connection.slot < 0 || connection.slot >= source.h1_timing.len
        || key.slot < 0 || key.slot >= source.h2_timing.len {
        return;
    }
    let from .= source.h1_timing[connection.slot];
    if from.generation == connection.generation && from.request == (if upgrade {
            connection.request_generation
        } else {
            key.stream_id as u64
        }) {
        source.h2_timing[key.slot] = from;
        let dest .= source.h2_timing[key.slot];
        dest.generation = key.slot_generation;
        dest.request = key.stream_id as u64;
        from = StatusTiming {
        };
        if source.duration_stats && connection.slot < source.h1_phases.len && key.slot < source.h2_phases.len {
            source.h2_phases[key.slot] = source.h1_phases[connection.slot];
            source.h1_phases[connection.slot] = StatusPhaseTimes {
            };
        }
    } else {
        status_timing_begin(source, key.slot, true, key.slot_generation, key.stream_id as u64);
    }
}

fn status_plain_setup(source: StatusSource?, accepted: i64) {
    guard source else {
        return;
    }
    if source.duration_stats {
        status_histogram_add(source.durations[6], status_age(status_duration_clock(source), accepted));
    }
}
