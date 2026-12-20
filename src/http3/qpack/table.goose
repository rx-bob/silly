namespace http3_qpack;

struct QpackDynEntry {
    abs_index: u64 = 0,
    name_off: i64 = 0,
    name_len: i64 = 0,
    val_off: i64 = 0,
    val_len: i64 = 0,
    size: i64 = 0,
    ref_count: i64 = 0,
}

root struct QpackDynamicTable {
    max_capacity: i64 = 0,
    capacity: i64 = 0,
    used_bytes: i64 = 0,
    insert_count: u64 = 0,
    dropped_count: u64 = 0,
    entries: QpackDynEntry[>..] = [],
    bytes: u8[>..] = [],
}

fn qpack_table_init(t: QpackDynamicTable&, max_capacity: i64) {
    var cap = max_capacity;
    if cap < 0 {
        cap = 0;
    }
    t.max_capacity = cap;
    t.capacity = 0;
    t.used_bytes = 0;
    t.insert_count = 0;
    t.dropped_count = 0;
    t.entries = [];
    t.bytes = [];
}

fn qpack_entry_size(name_len: i64, val_len: i64) -> i64 {
    return name_len + val_len + 32;
}

fn qpack_table_compact_if_needed(t: QpackDynamicTable&) {
    if t.entries.len == 0 {
        if t.bytes.len > 0 {
            t.bytes = [];
        }
        return;
    }
    let dead_prefix = t.entries[0].name_off;
    var threshold: i64 = 4096;
    if t.capacity > threshold {
        threshold = t.capacity;
    }
    if dead_prefix <= threshold {
        return;
    }
    var new_bytes: u8[>..] = [];
    for i in dead_prefix..t.bytes.len {
        new_bytes.push(t.bytes[i]);
    }
    t.bytes = copy(new_bytes);
    for i in t.entries.len {
        t.entries[i].name_off -= dead_prefix;
        t.entries[i].val_off -= dead_prefix;
    }
}

fn qpack_table_evict_to(t: QpackDynamicTable&, target_bytes: i64, enforce_refs: bool) -> bool {
    var evict_count: i64 = 0;
    var sim_used = t.used_bytes;
    while sim_used > target_bytes && evict_count < t.entries.len {
        if enforce_refs && t.entries[evict_count].ref_count > 0 {
            return false;
        }
        sim_used -= t.entries[evict_count].size;
        evict_count += 1;
    }
    if sim_used > target_bytes {
        return false;
    }
    if evict_count == 0 {
        return true;
    }
    t.used_bytes = sim_used;
    t.dropped_count += evict_count as u64;
    if evict_count >= t.entries.len {
        t.entries = [];
        t.bytes = [];
        return true;
    }
    var remaining: QpackDynEntry[>..] = [];
    for i in evict_count..t.entries.len {
        remaining.push(t.entries[i]);
    }
    t.entries = copy(remaining);
    qpack_table_compact_if_needed(t);
    return true;
}

fn qpack_table_set_capacity(t: QpackDynamicTable&, new_cap: i64, enforce_refs: bool) -> bool {
    if new_cap < 0 || new_cap > t.max_capacity {
        return false;
    }
    if new_cap < t.capacity {
        if !qpack_table_evict_to(t, new_cap, enforce_refs) {
            return false;
        }
    }
    t.capacity = new_cap;
    return true;
}

fn qpack_table_insert(
    t: QpackDynamicTable&,
    name: u8[:],
    value: u8[:],
    enforce_refs: bool
) -> bool {
    let entry_size = qpack_entry_size(name.len, value.len);
    if entry_size > t.capacity {
        return false;
    }
    let target = t.capacity - entry_size;
    if !qpack_table_evict_to(t, target, enforce_refs) {
        return false;
    }
    qpack_table_compact_if_needed(t);
    let name_off = t.bytes.len;
    for i in name.len {
        t.bytes.push(name[i]);
    }
    let val_off = t.bytes.len;
    for i in value.len {
        t.bytes.push(value[i]);
    }
    t.entries.push(QpackDynEntry {
        abs_index: t.insert_count,
        name_off: name_off,
        name_len: name.len,
        val_off: val_off,
        val_len: value.len,
        size: entry_size,
        ref_count: 0,
    });
    t.used_bytes += entry_size;
    t.insert_count += 1;
    return true;
}

fn qpack_table_rel_to_abs_encoder(t: QpackDynamicTable&, rel_idx: u64) -> i64 {
    if rel_idx >= t.insert_count - t.dropped_count {
        return -1;
    }
    return (t.insert_count - 1 - rel_idx) as i64;
}

fn qpack_table_rel_to_abs_section(base: u64, rel_idx: u64) -> i64 {
    if rel_idx >= base {
        return -1;
    }
    return (base - 1 - rel_idx) as i64;
}

fn qpack_table_post_base_to_abs(base: u64, post_idx: u64) -> u64 {
    return base + post_idx;
}

fn qpack_table_get_abs(t: QpackDynamicTable&, abs_idx: u64, out: QpackDynEntry&) -> bool {
    if abs_idx < t.dropped_count || abs_idx >= t.insert_count {
        return false;
    }
    let idx = (abs_idx - t.dropped_count) as i64;
    if idx < 0 || idx >= t.entries.len {
        return false;
    }
    out = t.entries[idx];
    return true;
}

fn qpack_table_duplicate(t: QpackDynamicTable&, rel_idx: u64, enforce_refs: bool) -> bool {
    let abs_i = qpack_table_rel_to_abs_encoder(t, rel_idx);
    if abs_i < 0 {
        return false;
    }
    var entry = QpackDynEntry {
        ..
    };
    if !qpack_table_get_abs(t, abs_i as u64, entry) {
        return false;
    }
    var name_copy: u8[>..] = [];
    for i in entry.name_len {
        name_copy.push(t.bytes[entry.name_off + i]);
    }
    var val_copy: u8[>..] = [];
    for i in entry.val_len {
        val_copy.push(t.bytes[entry.val_off + i]);
    }
    return qpack_table_insert(t, name_copy[0..name_copy.len], val_copy[0..val_copy.len], enforce_refs);
}

fn encode_prefix_int_dyn(val: u64, prefix_bits: i64, first_byte_mask: u8, out: u8[>..]&) {
    let mask: u64 = ((1 as u64) << prefix_bits) - 1;
    if val < mask {
        out.push(first_byte_mask | (val as u8));
        return;
    }
    out.push(first_byte_mask | (mask as u8));
    var rem: u64 = val - mask;
    while rem >= 128 {
        out.push(((rem & 0x7f) as u8) | 0x80);
        rem = rem >> 7;
    }
    out.push(rem as u8);
}
