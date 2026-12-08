namespace standalone;

extern "c" {
    fn yaml_realpath(path: const u8&, output: u8&) -> u64 = "realpath";
}

fn yaml_canonical_path(path: const u8[:], output: u8[..4096]&) -> bool {
    if path.len == 0 || path.len > 4096 {
        return false;
    }
    var input: u8[4097] = [0; 4097];
    for i in path.len {
        if path[i] == 0 {
            return false;
        }
        input[i] = path[i];
    }
    var resolved: u8[4096] = [0; 4096];
    if yaml_realpath(input[0], resolved[0]) == 0 {
        return false;
    }
    for i in resolved.len {
        if resolved[i] == 0 {
            output.append(resolved[..i]);
            return true;
        }
    }
    return false;
}
