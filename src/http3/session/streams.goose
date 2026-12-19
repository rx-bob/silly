namespace http3;

const H3_MAX_STREAMS: i64 = 100;

enum H3StreamPhase {
    Free,
    Open,
    HalfClosedRemote,
}

struct H3StreamKey {
    connection_slot: i64 = -1,
    connection_generation: u64 = 0,
    stream_id: i64 = 0,
    slot: i64 = -1,
    slot_generation: u64 = 0,
}

struct H3StreamSlot {
    key: H3StreamKey = H3StreamKey {
    },
    active_index: i64 = -1,
    phase: H3StreamPhase = H3StreamPhase.Free,
    headers_received: bool = false,
    body_bytes: i64 = 0,
    trailers_received: bool = false,
    completed: bool = false,
}

struct H3StreamOwner {
    active: i64 = 0,
    active_slots: i64[..H3_MAX_STREAMS] = [],
    free_slots: i64[..H3_MAX_STREAMS] = [],
    free_present: bool[H3_MAX_STREAMS] = [false; H3_MAX_STREAMS],
    slots: H3StreamSlot[>..] = [],
}

struct H3StreamConnection {
    slot: i64 = -1,
    generation: u64 = 0,
    highest_bidi_id: i64 = -4,
    active: i64 = 0,
    max_streams: i64 = H3_MAX_STREAMS,
    peer_goaway: bool = false,
    goaway_cutoff: i64 = -1,
}

fn h3_stream_key_equal(left: H3StreamKey, right: H3StreamKey) -> bool {
    return left.connection_slot == right.connection_slot
        && left.connection_generation == right.connection_generation
        && left.stream_id == right.stream_id
        && left.slot == right.slot
        && left.slot_generation == right.slot_generation;
}

fn h3_stream_current(owner: H3StreamOwner&, key: H3StreamKey) -> bool {
    if key.slot < 0 || key.slot >= owner.slots.len {
        return false;
    }
    let slot .= owner.slots[key.slot];
    return slot.phase != H3StreamPhase.Free
        && slot.key.connection_slot == key.connection_slot
        && slot.key.connection_generation == key.connection_generation
        && slot.key.stream_id == key.stream_id
        && slot.key.slot_generation == key.slot_generation;
}

fn h3_stream_owner_init(owner: H3StreamOwner&, capacity: i64) {
    let cap = if capacity > H3_MAX_STREAMS {
        H3_MAX_STREAMS
    } else if capacity < 0 {
        0
    } else {
        capacity
    };
    owner.slots.resize(cap, H3StreamSlot {
    });
    for index in cap {
        owner.slots[index] = H3StreamSlot {
        };
    }
    owner.active = 0;
    owner.active_slots.resize(0, 0);
    owner.free_slots.resize(0, 0);
    owner.free_present = [false; H3_MAX_STREAMS];
    for offset in cap {
        let index = cap - 1 - offset;
        owner.free_slots.push(index);
        owner.free_present[index] = true;
    }
}

fn h3_stream_open(owner: H3StreamOwner&, conn: H3StreamConnection&, id: i64) -> H3StreamKey {
    if conn.slot < 0 || conn.generation == 0 || id < 0 || id % 4 != 0
        || id <= conn.highest_bidi_id || conn.active >= conn.max_streams
        || owner.free_slots.len == 0 {
            return H3StreamKey {
            };
    }
    let slot_idx = owner.free_slots.pop();
    owner.free_present[slot_idx] = false;
    let slot .= owner.slots[slot_idx];
    let next_gen = slot.key.slot_generation + 1;
    let key = H3StreamKey {
        connection_slot: conn.slot,
        connection_generation: conn.generation,
        stream_id: id,
        slot: slot_idx,
        slot_generation: next_gen,
    };
    slot.key = key;
    slot.active_index = owner.active_slots.len;
    slot.phase = H3StreamPhase.Open;
    slot.headers_received = false;
    slot.body_bytes = 0;
    slot.trailers_received = false;
    slot.completed = false;
    owner.active_slots.push(slot_idx);
    owner.active += 1;
    conn.highest_bidi_id = id;
    conn.active += 1;
    return key;
}

fn h3_stream_close(owner: H3StreamOwner&, conn: H3StreamConnection&, key: H3StreamKey) -> bool {
    if !h3_stream_current(owner, key) {
        return false;
    }
    let slot .= owner.slots[key.slot];
    let active_idx = slot.active_index;
    let last_pos = owner.active_slots.len - 1;
    if active_idx >= 0 && active_idx <= last_pos {
        if active_idx != last_pos {
            let moved_slot = owner.active_slots[last_pos];
            owner.active_slots[active_idx] = moved_slot;
            owner.slots[moved_slot].active_index = active_idx;
        }
        owner.active_slots.pop();
    }
    slot.phase = H3StreamPhase.Free;
    slot.active_index = -1;
    slot.headers_received = false;
    slot.body_bytes = 0;
    slot.trailers_received = false;
    slot.completed = false;
    if !owner.free_present[key.slot] {
        owner.free_slots.push(key.slot);
        owner.free_present[key.slot] = true;
    }
    if owner.active > 0 {
        owner.active -= 1;
    }
    if conn.active > 0 {
        conn.active -= 1;
    }
    return true;
}
