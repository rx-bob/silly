namespace silly;

extern fn htpasswd_read_file(
    path: const u8[:],
    offset: i64,
    max: i64,
    out: u8[>..]&,
) -> i64 = "gs_os_read_file_range";

fn valid_basic_auth_realm(realm: const u8[:]) -> bool {
    if realm.len < 1 || realm.len > BASIC_AUTH_REALM_MAX {
        return false;
    }
    var i: i64 = 0;
    while i < realm.len {
        let b = realm[i];
        if b < 0x20 || b == 0x7f {
            return false;
        }
        i += 1;
    }
    return true;
}

fn format_www_authenticate(realm: const u8[:], out: u8[..544]&) -> bool {
    if !valid_basic_auth_realm(realm) {
        return false;
    }
    out.clear();
    let prefix = "Basic realm=\"";
    var i: i64 = 0;
    while i < prefix.len {
        out.push(prefix[i]);
        i += 1;
    }
    i = 0;
    while i < realm.len {
        let b = realm[i];
        if b == '\\' || b == '"' {
            out.push('\\');
        }
        out.push(b);
        i += 1;
    }
    out.push('"');
    return true;
}

fn is_apr1_char(b: u8) -> bool {
    if b == '.' || b == '/' {
        return true;
    }
    if b >= '0' && b <= '9' {
        return true;
    }
    if b >= 'A' && b <= 'Z' {
        return true;
    }
    if b >= 'a' && b <= 'z' {
        return true;
    }
    return false;
}

fn valid_htpasswd_username(username: const u8[:]) -> bool {
    if username.len < 1 || username.len > BASIC_AUTH_USERNAME_MAX {
        return false;
    }
    var i: i64 = 0;
    while i < username.len {
        let b = username[i];
        if b < 0x20 || b == 0x7f {
            return false;
        }
        i += 1;
    }
    return true;
}

fn is_blank_line(line: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < line.len {
        let b = line[i];
        if b != ' ' && b != '\t' {
            return false;
        }
        i += 1;
    }
    return true;
}

fn starts_with_bytes(data: const u8[:], prefix: const u8[:]) -> bool {
    if data.len < prefix.len {
        return false;
    }
    var i: i64 = 0;
    while i < prefix.len {
        if data[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn parse_apr1_hash(hash_part: const u8[:], entry: HtpasswdEntry&) -> bool {
    if !starts_with_bytes(hash_part, "$apr1$") {
        return false;
    }
    let salt_start: i64 = 6;
    var sep: i64 = -1;
    var i = salt_start;
    while i < hash_part.len {
        if hash_part[i] == '$' {
            sep = i;
            break;
        }
        i += 1;
    }
    if sep < 0 {
        return false;
    }
    let salt_len = sep - salt_start;
    if salt_len < 1 || salt_len > 8 {
        return false;
    }
    i = 0;
    while i < salt_len {
        let b = hash_part[salt_start + i];
        if !is_apr1_char(b) {
            return false;
        }
        entry.salt[i] = b;
        i += 1;
    }
    entry.salt_len = salt_len;

    let digest_start = sep + 1;
    let digest_len = hash_part.len - digest_start;
    if digest_len != 22 {
        return false;
    }
    i = 0;
    while i < 22 {
        let b = hash_part[digest_start + i];
        if !is_apr1_char(b) {
            return false;
        }
        entry.digest[i] = b;
        i += 1;
    }
    entry.kind = BasicAuthHashKind.Apr1;
    entry.digest_len = 22;
    return true;
}

fn parse_sha1_hash(hash_part: const u8[:], entry: HtpasswdEntry&) -> bool {
    if !starts_with_bytes(hash_part, "{SHA}") {
        return false;
    }
    let b64 = hash_part[5..hash_part.len];
    if b64.len != 28 {
        return false;
    }
    var raw: u8[20] = [0; 20];
    var out_len: i64 = 0;
    if !base64_decode_strict(b64, raw, out_len) || out_len != 20 {
        return false;
    }
    var i: i64 = 0;
    while i < 20 {
        entry.digest[i] = raw[i];
        i += 1;
    }
    entry.kind = BasicAuthHashKind.Sha1;
    entry.salt_len = 0;
    entry.digest_len = 20;
    return true;
}

fn parse_htpasswd_line(line: const u8[:], res: CompiledHtpasswd&, line_no: i64) -> BasicAuthError {
    if is_blank_line(line) || line[0] == '#' {
        return BasicAuthError.None;
    }
    var colon: i64 = -1;
    var i: i64 = 0;
    while i < line.len {
        if line[i] == ':' {
            colon = i;
            break;
        }
        i += 1;
    }
    if colon < 0 {
        return BasicAuthError.InvalidLine;
    }
    let username = line[0..colon];
    if !valid_htpasswd_username(username) {
        return BasicAuthError.InvalidLine;
    }
    if res.user_count >= BASIC_AUTH_USERS_MAX {
        return BasicAuthError.TooManyUsers;
    }
    if res.store.names.len + username.len > BASIC_AUTH_FILE_BYTES_MAX {
        return BasicAuthError.TooLarge;
    }

    let hash_part = line[colon + 1..line.len];
    var entry = HtpasswdEntry {
    };
    if starts_with_bytes(hash_part, "$apr1$") {
        if !parse_apr1_hash(hash_part, entry) {
            return BasicAuthError.InvalidHash;
        }
    } else if starts_with_bytes(hash_part, "{SHA}") {
        if !parse_sha1_hash(hash_part, entry) {
            return BasicAuthError.InvalidHash;
        }
    } else {
        return BasicAuthError.UnsupportedHash;
    }

    entry.username_off = res.store.names.len;
    entry.username_len = username.len;
    i = 0;
    while i < username.len {
        res.store.names.push(username[i]);
        i += 1;
    }
    res.store.entries.push(entry);
    res.user_count += 1;
    return BasicAuthError.None;
}

fn parse_htpasswd_bytes(input: const u8[:]) -> CompiledHtpasswd {
    var res = CompiledHtpasswd {
    };
    if input.len > BASIC_AUTH_FILE_BYTES_MAX {
        res.error = BasicAuthError.TooLarge;
        return res;
    }
    var pos: i64 = 0;
    var line_no: i64 = 1;
    while pos < input.len {
        var end = pos;
        while end < input.len && input[end] != '\n' {
            end += 1;
        }
        var line_end = end;
        if line_end > pos && input[line_end - 1] == '\r' {
            line_end -= 1;
        }
        let err = parse_htpasswd_line(input[pos..line_end], res, line_no);
        if err != BasicAuthError.None {
            res.error = err;
            res.error_line = line_no;
            return res;
        }
        pos = end + 1;
        line_no += 1;
    }
    return res;
}

fn load_htpasswd_file(path: const u8[:]) -> CompiledHtpasswd {
    var res = CompiledHtpasswd {
    };
    if path.len == 0 {
        res.error = BasicAuthError.InvalidFile;
        return res;
    }
    var i: i64 = 0;
    while i < path.len {
        if path[i] == 0 {
            res.error = BasicAuthError.InvalidFile;
            return res;
        }
        i += 1;
    }
    var buf: u8[>..] = [];
    let n = htpasswd_read_file(path, 0, BASIC_AUTH_FILE_BYTES_MAX + 1, buf);
    if n < 0 {
        res.error = BasicAuthError.InvalidFile;
        return res;
    }
    if buf.len > BASIC_AUTH_FILE_BYTES_MAX {
        res.error = BasicAuthError.TooLarge;
        return res;
    }
    return parse_htpasswd_bytes(buf);
}
