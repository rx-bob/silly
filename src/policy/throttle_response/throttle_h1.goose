namespace silly;

import .throttle_bucket;
import .throttle_parse;
import .throttle_router;
import .throttle_types;
import src.response.response;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;
import src.server.io.server_buffers;

fn h1_release_throttle(hooks: HookState&, slot_index: i64) {
    if slot_index < 0 || slot_index >= hooks.throttle_h1.len {
        return;
    }
    throttle_slot_release(hooks.throttle_h1[slot_index]);
}

fn h1_throttle_body_allowed(method: const u8[:], status: i32) -> bool {
    if method == "HEAD" {
        return false;
    }
    return status != 204 && status != 205 && status != 304 && status != 101;
}

fn h1_apply_response_throttle(
    connection: Connection&,
    buffers: ConnectionBuffers,
    response: Response&,
    method: const u8[:],
    now_ms: i64
) {
    if buffers.hooks.throttle_h1.len == 0 {
        return;
    }
    h1_release_throttle(buffers.hooks, connection.slot);
    if !throttle_response_leaf_enabled(buffers.rewrite_plan, connection.rewrite_leaf) {
        return;
    }
    let parsed = extract_and_mask_x_traffic(response);
    if !parsed.valid || parsed.rate_bps <= 0 || !h1_throttle_body_allowed(method, response.status) {
        return;
    }
    if connection.slot < 0 || connection.slot >= buffers.hooks.throttle_h1.len {
        return;
    }
    throttle_slot_arm(
        buffers.hooks.throttle_h1[connection.slot],
        parsed.rate_bps,
        now_ms,
        connection.generation,
        connection.request_generation,
    );
}
