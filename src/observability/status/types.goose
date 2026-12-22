namespace silly;

import src.observability.prometheus.cardinality;

const STATUS_ROWS_MAX = 32;
const STATUS_PERIOD_MS = 250;
const STATUS_FRESH_MS = 1000;
const STATUS_BYTES_MAX = 65536;
const STATUS_INTEGER_MAX = 9223372036854775807;
const STATUS_PHASE_COUNT = 7;
const STATUS_BUCKET_COUNT = 23;

struct StatusRow {
    owner: i64 = 0,
    listener: i64 = 0,
    connection: i64 = 0,
    generation: u64 = 0,
    request: u64 = 0,
    route: i64 = -1,
    protocol: i64 = 1,
    phase: i64 = 0,
    age: i64 = -1,
}

struct StatusHistogram {
    bins: i64[STATUS_BUCKET_COUNT] = [0; STATUS_BUCKET_COUNT],
    count: i64 = 0,
    minimum: i64 = 0,
    maximum: i64 = 0,
    sum_ms: i64 = 0,
}

struct StatusCounters {
    delivered: i64 = 0,
    cancelled: i64 = 0,
    generated_errors: i64 = 0,
    generated_client_errors: i64 = 0,
    generated_server_errors: i64 = 0,
    generated_h2_resets: i64 = 0,
    refused: i64 = 0,
    peer_cancelled: i64 = 0,
    h1_selected: i64 = 0,
    h2_selected: i64 = 0,
    failed: i64 = 0,
}

struct StatusFrame {
    epoch: i64 = 0,
    owner: i64 = 0,
    sequence: i64 = 0,
    sampled: i64 = -1,
    connections: i64 = 0,
    h1: i64 = 0,
    h2: i64 = 0,
    handshaking: i64 = 0,
    closing: i64 = 0,
    detecting: i64 = 0,
    established: i64 = 0,
    connection_limit: i64 = 0,
    handshake_limit: i64 = 0,
    h2_open: i64 = 0,
    h2_running: i64 = 0,
    h2_streaming: i64 = 0,
    h2_pending: i64 = 0,
    h2_pool_capacity: i64 = 0,
    h2_pool_used: i64 = 0,
    h2_pool_peak_sampled: i64 = 0,
    h2_at_open_limit: i64 = 0,
    h2_at_running_limit: i64 = 0,
    h2_at_streaming_limit: i64 = 0,
    drain_announcement: i64 = 0,
    drain_final: i64 = 0,
    drain_half_closed: i64 = 0,
    drain_oldest_ms: i64 = 0,
    drain_outstanding: i64 = 0,
    server_owned_bytes: i64 = 0,
    used_payload_bytes: i64 = 0,
    payload_capacity_bytes: i64 = 0,
    total_rows: i64 = 0,
    rows: StatusRow[..STATUS_ROWS_MAX] = [],
    counters: StatusCounters = StatusCounters {
    },
    durations: StatusHistogram[STATUS_PHASE_COUNT] = [StatusHistogram {
        }; STATUS_PHASE_COUNT],
}

struct StatusTiming {
    generation: u64 = 0,
    request: u64 = 0,
    start: i64 = -1,
}

struct StatusPhaseTimes {
    head: i64 = -1,
    body: i64 = -1,
    processing: i64 = -1,
    response: i64 = -1,
    response_end: i64 = -1,
}

let EMPTY_STATUS_TIMINGS: StatusTiming[0] = [];
let EMPTY_STATUS_PHASE_TIMES: StatusPhaseTimes[0] = [];

struct StatusWork {
    samples: i64 = 0,
    scanned_connections: i64 = 0,
    scanned_streams: i64 = 0,
    messages: i64 = 0,
    peer_polls: i64 = 0,
    encodes: i64 = 0,
    duration_clocks: i64 = 0,
}

struct StatusStorageDemand {
    sources: i64 = 0,
    h1_ages: i64 = 0,
    h2_ages: i64 = 0,
    h1_phases: i64 = 0,
    h2_phases: i64 = 0,
    prometheus_tables: i64 = 0,
}

struct StatusSource {
    work: StatusWork = StatusWork {
    },
    modules: i64 = 0,
    duration_stats: bool = false,
    owner: i64 = 0,
    expected: i64 = 1,
    listener_count: i64 = 1,
    h2_pool_peak_sampled: i64 = 0,
    epoch: i64 = 0,
    started: i64 = -1,
    now: i64 = -1,
    draining: bool = false,
    frames: StatusFrame[4] = [StatusFrame {
        }; 4],
    counters: StatusCounters = StatusCounters {
    },
    durations: StatusHistogram[STATUS_PHASE_COUNT] = [StatusHistogram {
        }; STATUS_PHASE_COUNT],
    h1_timing: StatusTiming[:] = EMPTY_STATUS_TIMINGS,
    h2_timing: StatusTiming[:] = EMPTY_STATUS_TIMINGS,
    h1_phases: StatusPhaseTimes[:] = EMPTY_STATUS_PHASE_TIMES,
    h2_phases: StatusPhaseTimes[:] = EMPTY_STATUS_PHASE_TIMES,
    prom_breakdown: PrometheusBreakdown[:] = EMPTY_PROM_BREAKDOWN,
}

fn status_add(left: i64, right: i64) -> i64 {
    return left + min(max(0, right), STATUS_INTEGER_MAX - left);
}

fn status_age(now: i64, start: i64) -> i64 {
    return if start < 0 || now < start {
        -1
    } else {
        now - start
    };
}
