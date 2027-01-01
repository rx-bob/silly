namespace silly;

const ROUTE_THROTTLE_RESPONSE_ENABLED_BIT: i64 = 34359738368;
const THROTTLE_RATE_MAX: i64 = 10737418240;
const THROTTLE_MAX_ELAPSED_MS: i64 = 1000;
const THROTTLE_BURST_CAP_BYTES: i64 = 262144;

struct ThrottleResponseOptions {
    enabled: bool = true,
}

struct ThrottleRateParse {
    valid: bool = false,
    rate_bps: i64 = 0,
}

struct ThrottleHeaderResult {
    found: bool = false,
    valid: bool = false,
    rate_bps: i64 = 0,
    stripped_count: i64 = 0,
}

struct ThrottleSlot {
    active: bool = false,
    rate_bps: i64 = 0,
    tokens: i64 = 0,
    rem_milli: i64 = 0,
    last_ms: i64 = 0,
    connection_generation: u64 = 0,
    stream_generation: u64 = 0,
}

let EMPTY_THROTTLE_SLOTS: ThrottleSlot[0] = [];
