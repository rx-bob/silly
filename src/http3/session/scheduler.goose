namespace http3;

import src.http3.wire.priority;

let H3_SCHED_QUANTUM: i64 = 4096;
let H3_URGENCY_LEVELS: i64 = 8;

struct H3SchedEntry {
    stream_id: i64 = 0,
    urgency: i64 = 3,
    incremental: bool = false,
    active: bool = false,
    quantum_spent: i64 = 0,
    enqueued_seq: u64 = 0,
}

struct H3StagedPriority {
    stream_id: i64 = 0,
    priority: http3_wire::H3Priority = http3_wire::H3Priority {
    },
    occupied: bool = false,
    staged_seq: u64 = 0,
}

root struct H3PriorityScheduler {
    entries: H3SchedEntry[>..] = [],
    staged: H3StagedPriority[>..] = [],
    active_count: i64 = 0,
    next_seq: u64 = 1,
    rr_cursor: i64[8] = [0; 8],
}

fn h3_sched_clamp_urgency(u: i64) -> i64 {
    if u < 0 {
        return 0;
    }
    if u >= H3_URGENCY_LEVELS {
        return H3_URGENCY_LEVELS - 1;
    }
    return u;
}

fn h3_sched_find_entry(sched: H3PriorityScheduler&, stream_id: i64) -> i64 {
    for i in sched.entries.len {
        if sched.entries[i].active && sched.entries[i].stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn h3_sched_consume_staged(
    sched: H3PriorityScheduler&,
    stream_id: i64,
    fallback: http3_wire::H3Priority,
) -> http3_wire::H3Priority {
    for i in sched.staged.len {
        if sched.staged[i].occupied && sched.staged[i].stream_id == stream_id {
            sched.staged[i].occupied = false;
            return sched.staged[i].priority;
        }
    }
    return fallback;
}

fn h3_sched_enqueue(sched: H3PriorityScheduler&, stream_id: i64, header_pri: http3_wire::H3Priority) {
    let pri = h3_sched_consume_staged(sched, stream_id, header_pri);
    let urgency = h3_sched_clamp_urgency(pri.urgency);
    let seq = sched.next_seq;
    sched.next_seq = sched.next_seq + 1;

    let existing = h3_sched_find_entry(sched, stream_id);
    if existing >= 0 {
        sched.entries[existing].urgency = urgency;
        sched.entries[existing].incremental = pri.incremental;
        sched.entries[existing].quantum_spent = 0;
        sched.entries[existing].enqueued_seq = seq;
        return;
    }

    for i in sched.entries.len {
        if !sched.entries[i].active {
            sched.entries[i].stream_id = stream_id;
            sched.entries[i].urgency = urgency;
            sched.entries[i].incremental = pri.incremental;
            sched.entries[i].active = true;
            sched.entries[i].quantum_spent = 0;
            sched.entries[i].enqueued_seq = seq;
            sched.active_count = sched.active_count + 1;
            return;
        }
    }

    sched.entries.push(H3SchedEntry {
        stream_id: stream_id,
        urgency: urgency,
        incremental: pri.incremental,
        active: true,
        quantum_spent: 0,
        enqueued_seq: seq,
    });
    sched.active_count = sched.active_count + 1;
}

fn h3_sched_stage_priority(sched: H3PriorityScheduler&, stream_id: i64, pri: http3_wire::H3Priority) {
    let seq = sched.next_seq;
    sched.next_seq = sched.next_seq + 1;

    var free_idx: i64 = -1;
    var oldest_idx: i64 = 0;
    var oldest_seq: u64 = 0;
    var has_oldest = false;

    for i in sched.staged.len {
        if sched.staged[i].occupied {
            if sched.staged[i].stream_id == stream_id {
                sched.staged[i].priority = pri;
                sched.staged[i].staged_seq = seq;
                return;
            }
            if !has_oldest || sched.staged[i].staged_seq < oldest_seq {
                oldest_seq = sched.staged[i].staged_seq;
                oldest_idx = i;
                has_oldest = true;
            }
        } else if free_idx < 0 {
            free_idx = i;
        }
    }

    if free_idx >= 0 {
        sched.staged[free_idx].stream_id = stream_id;
        sched.staged[free_idx].priority = pri;
        sched.staged[free_idx].occupied = true;
        sched.staged[free_idx].staged_seq = seq;
        return;
    }

    if sched.staged.len < H3_MAX_STREAMS {
        sched.staged.push(H3StagedPriority {
            stream_id: stream_id,
            priority: pri,
            occupied: true,
            staged_seq: seq,
        });
        return;
    }

    if has_oldest {
        sched.staged[oldest_idx].stream_id = stream_id;
        sched.staged[oldest_idx].priority = pri;
        sched.staged[oldest_idx].occupied = true;
        sched.staged[oldest_idx].staged_seq = seq;
    }
}

fn h3_sched_update_priority(sched: H3PriorityScheduler&, stream_id: i64, new_pri: http3_wire::H3Priority) {
    let clamped = http3_wire::H3Priority {
        urgency: h3_sched_clamp_urgency(new_pri.urgency),
        incremental: new_pri.incremental,
    };
    let idx = h3_sched_find_entry(sched, stream_id);
    if idx >= 0 {
        sched.entries[idx].urgency = clamped.urgency;
        sched.entries[idx].incremental = clamped.incremental;
        sched.entries[idx].quantum_spent = 0;
        sched.entries[idx].enqueued_seq = sched.next_seq;
        sched.next_seq = sched.next_seq + 1;
        return;
    }
    h3_sched_stage_priority(sched, stream_id, clamped);
}

fn h3_sched_pick_non_inc(sched: H3PriorityScheduler&, urgency: i64) -> i64 {
    var best_id: i64 = -1;
    var best_seq: u64 = 0;
    for i in sched.entries.len {
        let e = sched.entries[i];
        if e.active && e.urgency == urgency && !e.incremental {
            if best_id < 0 || e.enqueued_seq < best_seq {
                best_id = e.stream_id;
                best_seq = e.enqueued_seq;
            }
        }
    }
    return best_id;
}

fn h3_sched_pick_inc(sched: H3PriorityScheduler&, urgency: i64) -> i64 {
    let n = sched.entries.len;
    if n == 0 {
        return -1;
    }
    let start = sched.rr_cursor[urgency] % n;
    for offset in n {
        let idx = (start + offset) % n;
        let e = sched.entries[idx];
        if e.active && e.urgency == urgency && e.incremental {
            return e.stream_id;
        }
    }
    return -1;
}

fn h3_sched_pick_next(sched: H3PriorityScheduler&) -> i64 {
    if sched.active_count <= 0 {
        return -1;
    }
    for u in H3_URGENCY_LEVELS {
        let non_inc = h3_sched_pick_non_inc(sched, u);
        if non_inc >= 0 {
            return non_inc;
        }
        let inc = h3_sched_pick_inc(sched, u);
        if inc >= 0 {
            return inc;
        }
    }
    return -1;
}

fn h3_sched_on_written(sched: H3PriorityScheduler&, stream_id: i64, bytes_written: i64, finished: bool) {
    let idx = h3_sched_find_entry(sched, stream_id);
    if idx < 0 {
        return;
    }
    if finished {
        sched.entries[idx].active = false;
        sched.active_count = sched.active_count - 1;
        return;
    }
    if sched.entries[idx].incremental {
        sched.entries[idx].quantum_spent = sched.entries[idx].quantum_spent + bytes_written;
        if sched.entries[idx].quantum_spent >= H3_SCHED_QUANTUM {
            sched.entries[idx].quantum_spent = 0;
            let u = sched.entries[idx].urgency;
            if sched.entries.len > 0 {
                sched.rr_cursor[u] = (idx + 1) % sched.entries.len;
            }
        }
    }
}

fn h3_sched_remove(sched: H3PriorityScheduler&, stream_id: i64) {
    let idx = h3_sched_find_entry(sched, stream_id);
    if idx >= 0 {
        sched.entries[idx].active = false;
        sched.active_count = sched.active_count - 1;
    }
    for i in sched.staged.len {
        if sched.staged[i].occupied && sched.staged[i].stream_id == stream_id {
            sched.staged[i].occupied = false;
        }
    }
}
