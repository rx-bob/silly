namespace silly;

import .throttle_bucket;
import .throttle_parse;
import .throttle_router;
import .throttle_types;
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

fn h2_apply_response_throttle(hooks: HookState&, enabled: bool, arm: H2ThrottleArm, response: Response&) {
    if hooks.throttle_h2.len == 0 {
        return;
    }
    h2_release_throttle(hooks, arm.slot_index);
    if !enabled {
        return;
    }
    let parsed = extract_and_mask_x_traffic(response);
    if !parsed.valid || parsed.rate_bps <= 0 || !h2_throttle_body_allowed(arm.method, response.status) {
        return;
    }
    if arm.slot_index < 0 || arm.slot_index >= hooks.throttle_h2.len {
        return;
    }
    throttle_slot_arm(hooks.throttle_h2[arm.slot_index], parsed.rate_bps, arm.now_ms, arm.conn_gen, arm.stream_gen);
}
