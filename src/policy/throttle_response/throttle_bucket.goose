namespace silly;

import .throttle_types;

fn throttle_burst_cap(rate_bps: i64) -> i64 {
    if rate_bps <= 0 {
        return 1;
    }
    let burst = rate_bps / 10;
    if burst < 1 {
        return 1;
    }
    if burst > THROTTLE_BURST_CAP_BYTES {
        return THROTTLE_BURST_CAP_BYTES;
    }
    return burst;
}

fn throttle_slot_release(slot: ThrottleSlot&) {
    slot.active = false;
    slot.rate_bps = 0;
    slot.tokens = 0;
    slot.rem_milli = 0;
    slot.last_ms = 0;
    slot.connection_generation = 0;
    slot.stream_generation = 0;
}

fn throttle_slot_arm(slot: ThrottleSlot&, rate_bps: i64, now_ms: i64, conn_gen: u64, stream_gen: u64) {
    if rate_bps <= 0 || rate_bps > THROTTLE_RATE_MAX {
        throttle_slot_release(slot);
        return;
    }
    slot.active = true;
    slot.rate_bps = rate_bps;
    slot.tokens = throttle_burst_cap(rate_bps);
    slot.rem_milli = 0;
    slot.last_ms = now_ms;
    slot.connection_generation = conn_gen;
    slot.stream_generation = stream_gen;
}

fn throttle_slot_matches(slot: ThrottleSlot&, conn_gen: u64, stream_gen: u64) -> bool {
    return slot.active && slot.connection_generation == conn_gen && slot.stream_generation == stream_gen;
}

fn throttle_slot_refill(slot: ThrottleSlot&, now_ms: i64) {
    if !slot.active || slot.rate_bps <= 0 {
        return;
    }
    if now_ms <= slot.last_ms {
        return;
    }
    var elapsed = now_ms - slot.last_ms;
    if elapsed > THROTTLE_MAX_ELAPSED_MS {
        elapsed = THROTTLE_MAX_ELAPSED_MS;
    }
    slot.last_ms = now_ms;
    let cap = throttle_burst_cap(slot.rate_bps);
    let added_milli = slot.rem_milli + elapsed * slot.rate_bps;
    let whole = added_milli / 1000;
    slot.rem_milli = added_milli % 1000;
    let next_tokens = slot.tokens + whole;
    if next_tokens >= cap {
        slot.tokens = cap;
        slot.rem_milli = 0;
    } else {
        slot.tokens = next_tokens;
    }
}

fn throttle_slot_consume(slot: ThrottleSlot&, bytes: i64) {
    if !slot.active || bytes <= 0 {
        return;
    }
    if bytes >= slot.tokens {
        slot.tokens = 0;
    } else {
        slot.tokens -= bytes;
    }
}

fn throttle_slot_wait_ms(slot: ThrottleSlot&, remaining: i64) -> i64 {
    if !slot.active || slot.rate_bps <= 0 || slot.tokens > 0 {
        return 0;
    }
    let cap = throttle_burst_cap(slot.rate_bps);
    var target = slot.rate_bps / 50;
    if target < 1 {
        target = 1;
    }
    if target > cap {
        target = cap;
    }
    if remaining > 0 && remaining < target {
        target = remaining;
    }
    let need_milli = target * 1000 - slot.rem_milli;
    if need_milli <= 0 {
        return 1;
    }
    let wait = (need_milli + slot.rate_bps - 1) / slot.rate_bps;
    if wait < 1 {
        return 1;
    }
    return wait;
}
