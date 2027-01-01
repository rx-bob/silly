namespace silly;

import .throttle_bucket;
import .throttle_parse;
import .throttle_router;
import .throttle_types;
import src.http2.session.connection;
import src.http2.session.streams;
import src.response.response;
import src.runtime.lifecycle.lifecycle_types;

struct H2ThrottleArm {
    slot_index: i64 = -1,
    conn_gen: u64 = 0,
    stream_gen: u64 = 0,
    method: const u8[:] = "",
    now_ms: i64 = 0,
}

fn h2_release_throttle(hooks: HookState&, slot_index: i64) {
    if slot_index < 0 || slot_index >= hooks.throttle_h2.len {
        return;
    }
    throttle_slot_release(hooks.throttle_h2[slot_index]);
}

fn h2_throttle_body_allowed(method: const u8[:], status: i32) -> bool {
    if method == "HEAD" {
        return false;
    }
    return status != 204 && status != 205 && status != 304 && status != 101;
}

fn h2_arm_parsed_throttle(hooks: HookState&, arm: H2ThrottleArm, status: i32, parsed: ThrottleHeaderResult) {
    if !parsed.valid || parsed.rate_bps <= 0 || !h2_throttle_body_allowed(arm.method, status) {
        return;
    }
    if arm.slot_index < 0 || arm.slot_index >= hooks.throttle_h2.len {
        return;
    }
    throttle_slot_arm(hooks.throttle_h2[arm.slot_index], parsed.rate_bps, arm.now_ms, arm.conn_gen, arm.stream_gen);
}

fn h2_apply_response_throttle(hooks: HookState&, enabled: bool, arm: H2ThrottleArm, response: Response&) {
    if hooks.throttle_h2.len == 0 {
        return;
    }
    h2_release_throttle(hooks, arm.slot_index);
    if !enabled {
        return;
    }
    h2_arm_parsed_throttle(hooks, arm, response.status, extract_and_mask_x_traffic(response));
}

fn h2_apply_stream_throttle(hooks: HookState&, enabled: bool, arm: H2ThrottleArm, response: Response&) {
    if hooks.throttle_h2.len == 0 {
        return;
    }
    h2_release_throttle(hooks, arm.slot_index);
    if !enabled {
        return;
    }
    h2_arm_parsed_throttle(hooks, arm, response.status, extract_and_strip_x_traffic(response));
}

fn h2_throttle_active_slot(throttle: ThrottleSlot[:], key: H2StreamKey) -> i64 {
    if throttle.len == 0 || key.slot < 0 || key.slot >= throttle.len {
        return -1;
    }
    if !throttle_slot_matches(throttle[key.slot], key.connection_generation, key.slot_generation) {
        return -1;
    }
    return key.slot;
}

fn h2_throttle_stream_can_send(throttle: ThrottleSlot[:], key: H2StreamKey, request: H2RequestSlot&,
    now_ms: i64) -> bool {
        if throttle.len == 0 {
            return true;
        }
        if request.informational.scheduled < request.informational.used {
            return true;
        }
        let head_end = request.header_block.len - request.terminal_bytes;
        if !request.header_started || request.header_sent < head_end {
            return true;
        }
        if request.output_finished && request.response_sent == request.response_count {
            return true;
        }
        let idx = h2_throttle_active_slot(throttle, key);
        if idx < 0 {
            return true;
        }
        if now_ms >= 0 {
            throttle_slot_refill(throttle[idx], now_ms);
        }
        return throttle[idx].tokens > 0;
    }

fn h2_throttle_data_limit(throttle: ThrottleSlot[:], key: H2StreamKey, base: i64, now_ms: i64) -> i64 {
    let idx = h2_throttle_active_slot(throttle, key);
    if idx < 0 {
        return base;
    }
    if now_ms >= 0 {
        throttle_slot_refill(throttle[idx], now_ms);
    }
    if throttle[idx].tokens <= 0 {
        return 0;
    }
    return if throttle[idx].tokens < base {
        throttle[idx].tokens
    } else {
        base
    };
}

fn h2_throttle_consume(throttle: ThrottleSlot[:], key: H2StreamKey, bytes: i64) {
    let idx = h2_throttle_active_slot(throttle, key);
    if idx >= 0 {
        throttle_slot_consume(throttle[idx], bytes);
    }
}

fn h2_throttle_session_has_ready(owner: H2OwnerStorage&, session: H2ConnectionState&,
    throttle: ThrottleSlot[:], now_ms: i64) -> bool {
        if throttle.len == 0 {
            return session.ready_keys.len > 0;
        }
        for key in session.ready_keys {
            if h2_stream_current(owner.streams, key)
                && h2_throttle_stream_can_send(throttle, key, owner.requests[key.slot], now_ms) {
                    return true;
            }
        }
        return false;
    }

fn h2_throttle_session_wait_ms(owner: H2OwnerStorage&, session: H2ConnectionState&,
    throttle: ThrottleSlot[:], now_ms: i64) -> i64 {
        if throttle.len == 0 {
            return -1;
        }
        var best: i64 = -1;
        for key in session.ready_keys {
            if !h2_stream_current(owner.streams, key) {
                continue;
            }
            let idx = h2_throttle_active_slot(throttle, key);
            if idx < 0 {
                continue;
            }
            let slot .= throttle[idx];
            throttle_slot_refill(slot, now_ms);
            let req .= owner.requests[key.slot];
            let rem = req.response_count - req.response_sent;
            let w = if slot.tokens > 0 {
                0
            } else {
                throttle_slot_wait_ms(slot, rem)
            };
            if best < 0 || w < best {
                best = w;
            }
        }
        return best;
    }

fn h2_throttle_session_due(owner: H2OwnerStorage&, session: H2ConnectionState&,
    throttle: ThrottleSlot[:], now_ms: i64) -> bool {
        if throttle.len == 0 {
            return false;
        }
        for key in session.ready_keys {
            if !h2_stream_current(owner.streams, key) {
                continue;
            }
            let idx = h2_throttle_active_slot(throttle, key);
            if idx < 0 {
                continue;
            }
            throttle_slot_refill(throttle[idx], now_ms);
            if throttle[idx].tokens > 0 {
                return true;
            }
        }
        return false;
    }

fn h2_throttle_producer_paused(throttle: ThrottleSlot[:], key: H2StreamKey, now_ms: i64) -> bool {
    let idx = h2_throttle_active_slot(throttle, key);
    if idx < 0 {
        return false;
    }
    if now_ms >= 0 {
        throttle_slot_refill(throttle[idx], now_ms);
    }
    return throttle[idx].tokens <= 0;
}
