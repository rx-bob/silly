namespace silly;

import .fastcgi_wire_types;

const FCGI_HEAD_MAX_BYTES: i64 = 16384;
const FCGI_HEAD_MAX_FIELDS: i64 = 128;

struct FcgiHeaderField {
    name_off: u16 = 0,
    name_len: u16 = 0,
    val_off: u16 = 0,
    val_len: u16 = 0,
}

struct FcgiResponseHead {
    raw: u8[..FCGI_HEAD_MAX_BYTES] = [],
    fields: FcgiHeaderField[..FCGI_HEAD_MAX_FIELDS] = [],
    status_code: i32 = 200,
    has_status: bool = false,
    has_location: bool = false,
    has_content_length: bool = false,
    content_length: i64 = 0,
    head_complete: bool = false,
    failed: bool = false,
    error: FcgiError = FcgiError.None,
    scan_pos: i64 = 0,
    line_start: i64 = 0,
    pending_cr: bool = false,
}

fn fcgi_ascii_lower(b: u8) -> u8 {
    if b >= 'A' && b <= 'Z' {
        return b + 32;
    }
    return b;
}

fn fcgi_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in 0..a.len {
        if fcgi_ascii_lower(a[i]) != fcgi_ascii_lower(b[i]) {
            return false;
        }
    }
    return true;
}

fn fcgi_is_tchar(b: u8) -> bool {
    if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
        return true;
    }
    return b == '!' || b == '#' || b == '$' || b == '%' || b == '&' || b == '\'' ||
        b == '*' || b == '+' || b == '-' || b == '.' || b == '^' || b == '_' ||
        b == '`' || b == '|' || b == '~';
}

fn fcgi_is_hop_by_hop(name: const u8[:]) -> bool {
    return fcgi_eq_ci(name, "connection") ||
        fcgi_eq_ci(name, "transfer-encoding") ||
        fcgi_eq_ci(name, "keep-alive") ||
        fcgi_eq_ci(name, "upgrade") ||
        fcgi_eq_ci(name, "te");
}

fn fcgi_parse_status_value(val: const u8[:]) -> i32 {
    if val.len < 3 {
        return -1;
    }
    var code: i32 = 0;
    for i in 0..3 {
        let b = val[i];
        if b < '0' || b > '9' {
            return -1;
        }
        code = code * 10 + ((b - '0') as i32);
    }
    if val.len > 3 && val[3] != ' ' && val[3] != '\t' {
        return -1;
    }
    if code < 200 || code > 599 {
        return -1;
    }
    return code;
}

fn fcgi_parse_content_length(val: const u8[:]) -> i64 {
    if val.len == 0 {
        return -1;
    }
    var n: i64 = 0;
    for i in 0..val.len {
        let b = val[i];
        if b < '0' || b > '9' {
            return -1;
        }
        if n > 922337203685477580 {
            return -1;
        }
        n = n * 10 + ((b - '0') as i64);
    }
    return n;
}

fn fcgi_head_fail(head: FcgiResponseHead&, err: FcgiError) {
    head.failed = true;
    head.error = err;
}

fn fcgi_head_apply_field(head: FcgiResponseHead&, start: i64, colon: i64, val_start: i64, val_end: i64) -> bool {
    let name = head.raw[start..colon];
    let val = head.raw[val_start..val_end];

    if fcgi_eq_ci(name, "status") {
        let code = fcgi_parse_status_value(val);
        if code < 0 {
            fcgi_head_fail(head, FcgiError.InvalidHead);
            return false;
        }
        head.status_code = code;
        head.has_status = true;
        return true;
    }

    if fcgi_eq_ci(name, "location") {
        head.has_location = true;
    } else if fcgi_eq_ci(name, "content-length") {
        let cl = fcgi_parse_content_length(val);
        if cl < 0 {
            fcgi_head_fail(head, FcgiError.InvalidHead);
            return false;
        }
        if head.has_content_length && head.content_length != cl {
            fcgi_head_fail(head, FcgiError.InvalidHead);
            return false;
        }
        head.has_content_length = true;
        head.content_length = cl;
    }

    if fcgi_is_hop_by_hop(name) {
        return true;
    }

    if head.fields.len >= FCGI_HEAD_MAX_FIELDS {
        fcgi_head_fail(head, FcgiError.ResponseLimit);
        return false;
    }

    head.fields.push(FcgiHeaderField {
        name_off: start as u16,
        name_len: (colon - start) as u16,
        val_off: val_start as u16,
        val_len: (val_end - val_start) as u16,
    });
    return true;
}

fn fcgi_head_process_line(head: FcgiResponseHead&, start: i64, end: i64) -> bool {
    if end == start {
        if !head.has_status && head.has_location {
            head.status_code = 302;
        }
        head.head_complete = true;
        return true;
    }

    let first = head.raw[start];
    if first == ' ' || first == '\t' {
        fcgi_head_fail(head, FcgiError.InvalidHead);
        return false;
    }

    var colon: i64 = -1;
    for i in start..end {
        if head.raw[i] == ':' {
            colon = i;
            break;
        }
        if !fcgi_is_tchar(head.raw[i]) {
            fcgi_head_fail(head, FcgiError.InvalidHead);
            return false;
        }
    }
    if colon <= start {
        fcgi_head_fail(head, FcgiError.InvalidHead);
        return false;
    }

    var val_start = colon + 1;
    while val_start < end && (head.raw[val_start] == ' ' || head.raw[val_start] == '\t') {
        val_start += 1;
    }
    var val_end = end;
    while val_end > val_start && (head.raw[val_end - 1] == ' ' || head.raw[val_end - 1] == '\t') {
        val_end -= 1;
    }

    for i in val_start..val_end {
        let b = head.raw[i];
        if b == 0 || b == '\r' || b == '\n' || (b < 0x20 && b != '\t') || b == 0x7f {
            fcgi_head_fail(head, FcgiError.InvalidHead);
            return false;
        }
    }

    return fcgi_head_apply_field(head, start, colon, val_start, val_end);
}

fn fcgi_head_feed(head: FcgiResponseHead&, data: const u8[:]) -> i64 {
    if head.failed || head.head_complete {
        return 0;
    }

    var consumed: i64 = 0;
    while consumed < data.len && !head.head_complete && !head.failed {
        let b = data[consumed];
        consumed += 1;

        if b == 0 {
            fcgi_head_fail(head, FcgiError.InvalidHead);
            return consumed;
        }

        if head.pending_cr {
            head.pending_cr = false;
            if b != '\n' {
                fcgi_head_fail(head, FcgiError.InvalidHead);
                return consumed;
            }
            let line_end = head.raw.len;
            if !fcgi_head_process_line(head, head.line_start, line_end) {
                return consumed;
            }
            head.line_start = head.raw.len;
            continue;
        }

        if b == '\r' {
            head.pending_cr = true;
            continue;
        }

        if b == '\n' {
            let line_end = head.raw.len;
            if !fcgi_head_process_line(head, head.line_start, line_end) {
                return consumed;
            }
            head.line_start = head.raw.len;
            continue;
        }

        if head.raw.len >= FCGI_HEAD_MAX_BYTES {
            fcgi_head_fail(head, FcgiError.ResponseLimit);
            return consumed;
        }
        head.raw.push(b);
    }

    return consumed;
}

fn fcgi_head_field_name(head: const FcgiResponseHead&, idx: i64) -> const u8[:] {
    let f = head.fields[idx];
    let s = f.name_off as i64;
    let e = s + (f.name_len as i64);
    return head.raw[s..e];
}

fn fcgi_head_field_value(head: const FcgiResponseHead&, idx: i64) -> const u8[:] {
    let f = head.fields[idx];
    let s = f.val_off as i64;
    let e = s + (f.val_len as i64);
    return head.raw[s..e];
}
