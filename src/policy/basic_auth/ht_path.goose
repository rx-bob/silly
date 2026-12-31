namespace silly;

fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return ((c - 'a') as i32) + 10;
    }
    if c >= 'A' && c <= 'F' {
        return ((c - 'A') as i32) + 10;
    }
    return -1;
}

fn is_ht_protected_path(target: const u8[:]) -> bool {
    let n = target.len;
    var i: i64 = 0;
    var seg_pos: i64 = 0;
    var seg_dot_ht = true;

    while i < n {
        let raw = target[i];
        if raw == '?' || raw == '#' {
            break;
        }
        var b = raw;
        if raw == '%' && i + 2 < n {
            let hi = hex_nibble(target[i + 1]);
            let lo = hex_nibble(target[i + 2]);
            if hi >= 0 && lo >= 0 {
                b = ((hi << 4) | lo) as u8;
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }

        if b == '/' || b == '\\' {
            seg_pos = 0;
            seg_dot_ht = true;
            continue;
        }

        if seg_pos == 0 {
            if b != '.' {
                seg_dot_ht = false;
            }
            seg_pos = 1;
        } else if seg_pos == 1 {
            if seg_dot_ht && (b != 'h' && b != 'H') {
                seg_dot_ht = false;
            }
            seg_pos = 2;
        } else if seg_pos == 2 {
            if seg_dot_ht && (b == 't' || b == 'T') {
                return true;
            }
            seg_dot_ht = false;
            seg_pos = 3;
        }
    }
    return false;
}
