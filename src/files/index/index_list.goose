namespace silly;

fn index_bytes_equal(a: const u8[:], b: const u8[:]) -> bool {
    if (a.len != b.len) {
        return false;
    }
    var i: i64 = 0;
    while (i < a.len) {
        if (a[i] != b[i]) {
            return false;
        }
        i += 1;
    }
    return true;
}

fn index_valid_name(name: const u8[:]) -> bool {
    if (name.len == 0 || name.len > INDEX_NAME_BYTES_MAX) {
        return false;
    }
    if (name.len == 1 && name[0] == '.') {
        return false;
    }
    if (name.len == 2 && name[0] == '.' && name[1] == '.') {
        return false;
    }
    var i: i64 = 0;
    while (i < name.len) {
        let ch: u8 = name[i];
        if (ch == '/' || ch == '\\' || ch == 0 || ch < 32 || ch == 127) {
            return false;
        }
        i += 1;
    }
    return true;
}

fn index_list_empty() -> IndexList {
    return IndexList {
        entries: [],
        limits_max: INDEX_ENTRIES_MAX
    };
}

fn index_list_default() -> IndexList {
    var out: IndexList = index_list_empty();
    var i: i64 = 0;
    while (i < DEFAULT_INDEX_ENTRIES.len) {
        out.entries.push(DEFAULT_INDEX_ENTRIES[i]);
        i += 1;
    }
    return out;
}

fn index_list_clone(parent: const IndexList&) -> IndexList {
    var out: IndexList = IndexList {
        entries: [],
        limits_max: parent.limits_max
    };
    var i: i64 = 0;
    while (i < parent.entries.len) {
        out.entries.push(parent.entries[i]);
        i += 1;
    }
    return out;
}

fn index_list_clear(list: IndexList&) {
    list.entries.clear();
}

fn index_list_add(list: IndexList&, name: const u8[:]) -> IndexError {
    if (!index_valid_name(name)) {
        return IndexError.InvalidName;
    }
    var i: i64 = 0;
    while (i < list.entries.len) {
        if (index_bytes_equal(list.entries[i].name, name)) {
            return IndexError.None;
        }
        i += 1;
    }
    var cap: i64 = INDEX_ENTRIES_MAX;
    if (list.limits_max > 0) {
        cap = list.limits_max;
    }
    if (list.entries.len >= cap) {
        return IndexError.EntryLimit;
    }
    var entry: IndexEntry = IndexEntry {};
    i = 0;
    while (i < name.len) {
        entry.name.push(name[i]);
        i += 1;
    }
    list.entries.push(entry);
    return IndexError.None;
}

fn index_list_compile(list: const IndexList&) -> CompiledIndexList {
    var out = CompiledIndexList {
    };
    var i: i64 = 0;
    while (i < list.entries.len && i < INDEX_ENTRIES_MAX) {
        out.entries.push(list.entries[i]);
        i += 1;
    }
    return out;
}

fn index_list_equal(a: const IndexEntry[:], b: const IndexEntry[:]) -> bool {
    if (a.len != b.len) {
        return false;
    }
    var i: i64 = 0;
    while (i < a.len) {
        if (!index_bytes_equal(a[i].name, b[i].name)) {
            return false;
        }
        i += 1;
    }
    return true;
}
