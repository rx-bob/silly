namespace silly;

fn index_path_ends_with_slash(path: const u8[:]) -> bool {
    return path.len > 0 && path[path.len - 1] == '/';
}

fn index_build_candidate_path(
    out: u8[..4096]&,
    dir_path: const u8[:],
    name: const u8[:]
) -> bool {
    out.clear();
    if (dir_path.len == 0 || dir_path[0] != '/' || dir_path[dir_path.len - 1] != '/') {
        return false;
    }
    if (name.len == 0 || name.len > INDEX_NAME_BYTES_MAX) {
        return false;
    }
    var extra: i64 = 0;
    var i: i64 = 0;
    while (i < name.len) {
        if (name[i] == '%') {
            extra += 2;
        }
        i += 1;
    }
    if (dir_path.len + name.len + extra > 4096) {
        return false;
    }
    i = 0;
    while (i < dir_path.len) {
        out.push(dir_path[i]);
        i += 1;
    }
    i = 0;
    while (i < name.len) {
        let ch: u8 = name[i];
        if (ch == '%') {
            out.push('%');
            out.push('2');
            out.push('5');
        } else {
            out.push(ch);
        }
        i += 1;
    }
    return true;
}
