namespace silly;

import src.transport.resolver.resolver_types;

const RESOLVER_MAX_I64: i64 = 9223372036854775807;

fn saturating_deadline_ms(now_ms: i64, timeout_ms: i64) -> i64 {
    if timeout_ms <= 0 {
        return now_ms;
    }
    if now_ms > RESOLVER_MAX_I64 - timeout_ms {
        return RESOLVER_MAX_I64;
    }
    return now_ms + timeout_ms;
}

fn resolver_reset_slots<Tag>(r: Resolver<Tag>&, count: i32) {
    r.slot_count = count;
    r.active_count = 0;
    r.queued_count = 0;
    r.dispatched_active_count = 0;
    r.queued_head = -1;
    r.queued_tail = -1;
    r.free_top = count;
    for i in count {
        let idx = (count - 1 - i) as i32;
        r.free_stack[i] = idx;
        r.slots[i].state = ResolverSlotState.Free;
        r.slots[i].generation = 0;
        r.slots[i].port = 0;
        r.slots[i].deadline_ms = 0;
        r.slots[i].user_data = 0;
        r.slots[i].prev_queued = -1;
        r.slots[i].next_queued = -1;
        r.slots[i].host.clear();
    }
}

fn resolver_queue_unlink<Tag>(r: Resolver<Tag>&, slot_id: i32) {
    let prev = r.slots[slot_id].prev_queued;
    let next = r.slots[slot_id].next_queued;
    if prev >= 0 {
        r.slots[prev].next_queued = next;
    } else if r.queued_head == slot_id {
        r.queued_head = next;
    }
    if next >= 0 {
        r.slots[next].prev_queued = prev;
    } else if r.queued_tail == slot_id {
        r.queued_tail = prev;
    }
    r.slots[slot_id].prev_queued = -1;
    r.slots[slot_id].next_queued = -1;
}

fn resolver_alloc_slot<Tag>(r: Resolver<Tag>&, host: const u8[:], port: i32,
    deadline_ms: i64, user_data: i64) -> i32 {
        if r.free_top <= 0 {
            return -1;
        }
        r.free_top -= 1;
        let slot_id = r.free_stack[r.free_top];
        r.slots[slot_id].generation += 1;
        r.slots[slot_id].state = ResolverSlotState.Queued;
        r.slots[slot_id].port = port;
        r.slots[slot_id].deadline_ms = deadline_ms;
        r.slots[slot_id].user_data = user_data;
        r.slots[slot_id].host.clear();
        for i in host.len {
            r.slots[slot_id].host.push(host[i]);
        }
        r.slots[slot_id].prev_queued = r.queued_tail;
        r.slots[slot_id].next_queued = -1;
        if r.queued_tail >= 0 {
            r.slots[r.queued_tail].next_queued = slot_id;
        } else {
            r.queued_head = slot_id;
        }
        r.queued_tail = slot_id;
        r.active_count += 1;
        r.queued_count += 1;
        return slot_id;
    }

fn resolver_next_dispatchable_slot<Tag>(r: Resolver<Tag>&, now_ms: i64) -> i32 {
    var cursor = r.queued_head;
    while cursor >= 0 {
        if now_ms < r.slots[cursor].deadline_ms {
            return cursor;
        }
        cursor = r.slots[cursor].next_queued;
    }
    return -1;
}

fn resolver_mark_dispatched<Tag>(r: Resolver<Tag>&, slot_id: i32) {
    resolver_queue_unlink(r, slot_id);
    r.queued_count -= 1;
    r.dispatched_active_count += 1;
    r.slots[slot_id].state = ResolverSlotState.Dispatched;
}

fn resolver_release_slot<Tag>(r: Resolver<Tag>&, slot_id: i32) {
    if r.slots[slot_id].state == ResolverSlotState.Queued {
        resolver_queue_unlink(r, slot_id);
        r.queued_count -= 1;
    } else if r.slots[slot_id].state == ResolverSlotState.Dispatched {
        r.dispatched_active_count -= 1;
    } else {
        return;
    }
    r.slots[slot_id].state = ResolverSlotState.Free;
    r.slots[slot_id].port = 0;
    r.slots[slot_id].deadline_ms = 0;
    r.slots[slot_id].user_data = 0;
    r.slots[slot_id].host.clear();
    r.active_count -= 1;
    r.free_stack[r.free_top] = slot_id;
    r.free_top += 1;
}

fn resolver_ticket_matches<Tag>(r: Resolver<Tag>&, ticket: ResolverTicket) -> bool {
    if !r.active || ticket.epoch != r.epoch {
        return false;
    }
    if ticket.slot_id < 0 || ticket.slot_id >= r.slot_count {
        return false;
    }
    if r.slots[ticket.slot_id].state == ResolverSlotState.Free {
        return false;
    }
    return r.slots[ticket.slot_id].generation == ticket.generation;
}
