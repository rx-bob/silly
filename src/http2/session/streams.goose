namespace silly;

import src.http2.session.windows;

const H2_STREAMS_PER_OWNER = 2;
const H2_STREAMS_PER_CONNECTION = 2;

enum H2StreamPhase {
    Free,
    Open,
    HalfClosedRemote,
    HalfClosedLocal,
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
    phase: H2StreamPhase = H2StreamPhase.Free,
    window: H2Window = H2Window {
    },
}

struct H2StreamOwner {
    slots: H2StreamSlot[H2_STREAMS_PER_OWNER] = [H2StreamSlot {
        }; H2_STREAMS_PER_OWNER],
    active: i64 = 0,
}

struct H2StreamConnection {
    slot: i64 = -1,
    generation: u64 = 0,
    highest: i64 = 0,
    active: i64 = 0,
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
    if connection.active >= H2_STREAMS_PER_CONNECTION {
        return H2StreamKey {
        };
    }
    for index in owner.slots.len {
        let slot .= owner.slots[index];
        if slot.phase == H2StreamPhase.Free && slot.key.slot_generation < 0xffffffffffffffff {
            let key = H2StreamKey {
                connection_slot: connection_slot,
                connection_generation: connection_generation,
                stream_id: id,
                slot: index,
                slot_generation: slot.key.slot_generation + 1,
            };
            slot.key = key;
            slot.phase = H2StreamPhase.Open;
            slot.window = H2Window {
                send: connection.initial_send,
                ..
            };
            owner.active += 1;
            connection.active += 1;
            return key;
        }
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
    owner.active -= 1;
    connection.active -= 1;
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
    for &slot in owner.slots {
        let key = slot.key;
        if slot.phase != H2StreamPhase.Free && key.connection_slot == connection_slot
            && key.connection_generation == connection_generation && key.stream_id == id {
            return key;
        }
    }
    return H2StreamKey {
    };
}
