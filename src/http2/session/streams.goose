namespace silly;

import src.http2.session.windows;

const H2_MAX_STREAMS = 256;

enum H2StreamPhase {
    Free,
    Open,
    HalfClosedRemote,
    HalfClosedLocal,
}

enum H2StreamMode {
    Normal,
    Tunnel,
}

struct H2StreamKey {
    connection_slot: i64 = -1,
    connection_generation: u64 = 0,
    stream_id: i64 = 0,
    slot: i64 = -1,
    slot_generation: u64 = 0,
}

struct H2StreamSlot {
    key: H2StreamKey = H2StreamKey {
    },
    active_index: i64 = -1,
    phase: H2StreamPhase = H2StreamPhase.Free,
    mode: H2StreamMode = H2StreamMode.Normal,
    tunnel_index: i64 = -1,
    window: H2Window = H2Window {
    },
}

struct H2StreamOwner {
    active: i64 = 0,
    active_slots: i64[..H2_MAX_STREAMS] = [],
    producer_active: i64[..H2_MAX_STREAMS] = [],
    free_slots: i64[..H2_MAX_STREAMS] = [],
    free_present: bool[H2_MAX_STREAMS] = [false; H2_MAX_STREAMS],
    slots: H2StreamSlot[>..] = [],
}

struct H2StreamConnection {
    slot: i64 = -1,
    generation: u64 = 0,
    highest: i64 = 0,
    active: i64 = 0,
    max_streams: i64 = 2,
    initial_send: i64 = H2_INITIAL_CREDIT,
    peer_goaway: bool = false,
}

fn h2_stream_key_equal(left: H2StreamKey, right: H2StreamKey) -> bool {
    return left.connection_slot == right.connection_slot && left.connection_generation == right.connection_generation
        && left.stream_id == right.stream_id && left.slot == right.slot
        && left.slot_generation == right.slot_generation;
}

fn h2_stream_current(owner: H2StreamOwner&, key: H2StreamKey) -> bool {
    if key.slot < 0 || key.slot >= owner.slots.len {
        return false;
    }
    let slot .= owner.slots[key.slot];
    return slot.phase != H2StreamPhase.Free && slot.key.connection_slot == key.connection_slot
        && slot.key.connection_generation == key.connection_generation && slot.key.stream_id == key.stream_id
        && slot.key.slot_generation == key.slot_generation;
}

fn h2_stream_producer_active(owner: H2StreamOwner&, index: i64) -> bool {
    for slot in owner.producer_active {
        if slot == index {
            return true;
        }
    }
    return false;
}

fn h2_stream_owner_init(owner: H2StreamOwner&, slots: H2StreamSlot[:]) {
    owner.slots.resize(slots.len, H2StreamSlot {
        });
    for index in slots.len {
        owner.slots[index] = slots[index];
    }
    owner.active = 0;
    owner.active_slots.resize(0, 0);
    owner.producer_active.resize(0, 0);
    owner.free_slots.resize(0, 0);
    owner.free_present = [false; H2_MAX_STREAMS];
    for offset in owner.slots.len {
        let index = owner.slots.len - 1 - offset;
        assert(owner.free_slots.len < owner.free_slots.cap);
        owner.free_slots.push(index);
        owner.free_present[index] = true;
    }
}

fn h2_stream_owner_recycle(owner: H2StreamOwner&, index: i64) {
    if index < 0 || index >= owner.slots.len || owner.slots[index].phase != H2StreamPhase.Free
        || h2_stream_producer_active(owner, index) {
        return;
    }
    if owner.free_present[index] {
        return;
    }
    assert(owner.free_slots.len < owner.free_slots.cap);
    owner.free_slots.push(index);
    owner.free_present[index] = true;
}

fn h2_stream_open(owner: H2StreamOwner&, connection: H2StreamConnection&,
    connection_slot: i64, connection_generation: u64, id: i64) -> H2StreamKey {
    if connection_slot < 0 || connection_generation == 0 || id <= connection.highest
        || id % 2 != 1 || id > H2_MAX_CREDIT {
        return H2StreamKey {
        };
    }
    if connection.generation == 0 {
        connection.slot = connection_slot;
        connection.generation = connection_generation;
    }
    if connection.slot != connection_slot || connection.generation != connection_generation {
        return H2StreamKey {
        };
    }
    connection.highest = id;
    if connection.active >= connection.max_streams {
        return H2StreamKey {
        };
    }
    while owner.free_slots.len > 0 {
        let last = owner.free_slots.len - 1;
        let index = owner.free_slots[last];
        owner.free_slots.resize(last, 0);
        owner.free_present[index] = false;
        let slot .= owner.slots[index];
        if slot.phase != H2StreamPhase.Free || h2_stream_producer_active(owner, index) {
            continue;
        }
        if slot.key.slot_generation >= 0xffffffffffffffff {
            continue;
        }
        let key = H2StreamKey {
            connection_slot: connection_slot,
            connection_generation: connection_generation,
            stream_id: id,
            slot: index,
            slot_generation: slot.key.slot_generation + 1,
        };
        slot.key = key;
        slot.active_index = owner.active_slots.len;
        slot.phase = H2StreamPhase.Open;
        slot.mode = H2StreamMode.Normal;
        slot.tunnel_index = -1;
        slot.window = H2Window {
            send: connection.initial_send,
            ..
        };
        owner.active += 1;
        assert(owner.active_slots.len < owner.active_slots.cap);
        owner.active_slots.push(index);
        connection.active += 1;
        return key;
    }
    return H2StreamKey {
    };
}

fn h2_stream_release(owner: H2StreamOwner&, connection: H2StreamConnection&, key: H2StreamKey) -> bool {
    if connection.slot != key.connection_slot || connection.generation != key.connection_generation
        || !h2_stream_current(owner, key) {
        return false;
    }
    owner.slots[key.slot].phase = H2StreamPhase.Free;
    owner.slots[key.slot].mode = H2StreamMode.Normal;
    owner.slots[key.slot].tunnel_index = -1;
    let active_index = owner.slots[key.slot].active_index;
    assert(active_index >= 0);
    assert(active_index < owner.active_slots.len);
    let last_index = owner.active_slots.len - 1;
    let moved = owner.active_slots[last_index];
    owner.active_slots[active_index] = moved;
    owner.slots[moved].active_index = active_index;
    owner.active_slots.resize(last_index, 0);
    owner.slots[key.slot].active_index = -1;
    owner.active -= 1;
    connection.active -= 1;
    h2_stream_owner_recycle(owner, key.slot);
    return true;
}

fn h2_stream_end(owner: H2StreamOwner&, connection: H2StreamConnection&, key: H2StreamKey, remote: bool) -> bool {
    if connection.slot != key.connection_slot || connection.generation != key.connection_generation
        || !h2_stream_current(owner, key) {
        return false;
    }
    let slot .= owner.slots[key.slot];
    if slot.phase == H2StreamPhase.Open {
        slot.phase = if remote {
            H2StreamPhase.HalfClosedRemote
        } else {
            H2StreamPhase.HalfClosedLocal
        };
        return false;
    }
    if (remote && slot.phase == H2StreamPhase.HalfClosedLocal)
        || (!remote && slot.phase == H2StreamPhase.HalfClosedRemote) {
        return h2_stream_release(owner, connection, key);
    }
    return false;
}

fn h2_stream_find(owner: H2StreamOwner&, connection_slot: i64, connection_generation: u64, id: i64) -> H2StreamKey {
    for slot_index in owner.active_slots {
        let slot .= owner.slots[slot_index];
        let key = slot.key;
        if key.connection_slot == connection_slot
            && key.connection_generation == connection_generation && key.stream_id == id {
            return key;
        }
    }
    return H2StreamKey {
    };
}
