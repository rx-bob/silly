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

fn h1_active_throttle_slot(hooks: HookState&, connection: Connection&) -> i64 {
    if hooks.throttle_h1.len == 0 || connection.slot < 0 || connection.slot >= hooks.throttle_h1.len {
        return -1;
    }
    if !throttle_slot_matches(hooks.throttle_h1[connection.slot], connection.generation,
        connection.request_generation) {
            return -1;
        }
    return connection.slot;
}

fn h1_buffered_write_budget(connection: Connection&, hooks: HookState&, base_budget: i64, now_ms: i64) -> i64 {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return base_budget;
    }
    if connection.phase != ConnectionPhase.Writing || connection.head_sent < connection.head_bytes
        || connection.body_sent >= connection.body_bytes {
            return base_budget;
    }
    if connection.tls_operation == 2 && connection.tls_write_len > 0 {
        return base_budget;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, now_ms);
    if slot.tokens <= 0 {
        return 0;
    }
    return if slot.tokens < base_budget {
        slot.tokens
    } else {
        base_budget
    };
}

fn h1_buffered_consume(connection: Connection&, hooks: HookState&, body_sent_before: i64) {
    let delta = connection.body_sent - body_sent_before;
    if delta <= 0 {
        return;
    }
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return;
    }
    throttle_slot_consume(hooks.throttle_h1[idx], delta);
}

fn h1_throttle_write_paused(hooks: HookState&, connection: Connection&) -> bool {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return false;
    }
    if connection.head_sent < connection.head_bytes || connection.body_sent >= connection.body_bytes {
        return false;
    }
    return hooks.throttle_h1[idx].tokens <= 0;
}

fn h1_throttle_poll_interest(hooks: HookState&, connection: Connection&, base: i32) -> i32 {
    if !connection.h2_active && connection.phase == ConnectionPhase.Writing && connection.tls_operation != 2
        && h1_throttle_write_paused(hooks, connection) {
            return base & ~silly_transport::WRITE;
    }
    return base;
}

fn h1_throttle_wait_ms(hooks: HookState&, connection: Connection&, now_ms: i64) -> i64 {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 || connection.phase != ConnectionPhase.Writing || connection.head_sent < connection.head_bytes
        || connection.body_sent >= connection.body_bytes {
            return -1;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, now_ms);
    if slot.tokens > 0 {
        return 0;
    }
    return throttle_slot_wait_ms(slot, connection.body_bytes - connection.body_sent);
}

fn h1_throttle_due(hooks: HookState&, connection: Connection&, now_ms: i64) -> bool {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 || connection.phase != ConnectionPhase.Writing || connection.head_sent < connection.head_bytes
        || connection.body_sent >= connection.body_bytes {
            return false;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, now_ms);
    return slot.tokens > 0;
}

fn h1_stream_write_budget(
    connection: Connection&,
    hooks: HookState&,
    cursor: WireCursor,
    prefix_len: i64,
    payload_len: i64,
    base_budget: i64
) -> i64 {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return base_budget;
    }
    if connection.tls_operation == 2 && connection.tls_write_len > 0 {
        return base_budget;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, connection.turn_ms);
    if cursor.prefix_sent < prefix_len {
        let rem_prefix = prefix_len - cursor.prefix_sent;
        let allowed = rem_prefix + slot.tokens;
        return if allowed < base_budget {
            allowed
        } else {
            base_budget
        };
    }
    if cursor.payload_sent < payload_len {
        if slot.tokens <= 0 {
            return 0;
        }
        return if slot.tokens < base_budget {
            slot.tokens
        } else {
            base_budget
        };
    }
    return base_budget;
}

fn h1_stream_consume(connection: Connection&, hooks: HookState&, payload_before: i64, payload_after: i64) {
    let delta = payload_after - payload_before;
    if delta <= 0 {
        return;
    }
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return;
    }
    throttle_slot_consume(hooks.throttle_h1[idx], delta);
}

fn h1_stream_throttle_paused(hooks: HookState&, connection: Connection&) -> bool {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return false;
    }
    return hooks.throttle_h1[idx].tokens <= 0;
}

fn h1_stream_producer_paused(hooks: HookState&, connection: Connection&, now_ms: i64) -> bool {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return false;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, now_ms);
    return slot.tokens <= 0;
}

fn h1_stream_wait_ms(hooks: HookState&, connection: Connection&, remaining: i64, now_ms: i64) -> i64 {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return -1;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, now_ms);
    if slot.tokens > 0 {
        return 0;
    }
    return throttle_slot_wait_ms(slot, remaining);
}

fn h1_stream_due(hooks: HookState&, connection: Connection&, now_ms: i64) -> bool {
    let idx = h1_active_throttle_slot(hooks, connection);
    if idx < 0 {
        return false;
    }
    let slot .= hooks.throttle_h1[idx];
    throttle_slot_refill(slot, now_ms);
    return slot.tokens > 0;
}
