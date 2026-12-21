namespace silly;

import std;

import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.request.headers.headers;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;

fn reset_slot_access_telemetry(hooks: HookState&, slot: i64) {
    if slot < 0 || slot >= hooks.access_telemetry.len {
        return;
    }
    let conn_id = hooks.access_telemetry[slot].connection_id;
    reset_access_telemetry(hooks.access_telemetry[slot]);
    hooks.access_telemetry[slot].connection_id = conn_id;
}

fn b64_val(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' {
        return (c - 'A') as i64;
    }
    if c >= 'a' && c <= 'z' {
        return (c - 'a') as i64 + 26;
    }
    if c >= '0' && c <= '9' {
        return (c - '0') as i64 + 52;
    }
    if c == '+' {
        return 62;
    }
    if c == '/' {
        return 63;
    }
    return -1;
}

fn ascii_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        let ca = if a[i] >= 'A' && a[i] <= 'Z' { a[i] + 32 } else { a[i] };
        let cb = if b[i] >= 'A' && b[i] <= 'Z' { b[i] + 32 } else { b[i] };
        if ca != cb {
            return false;
        }
    }
    return true;
}

fn decode_basic_auth_user(headers: const HeaderView[:], out: u8[:]) -> i64 {
    for i in headers.len {
        let h = headers[i];
        if h.name.len == 13 && ascii_eq_ci(h.name, "authorization") {
            let v = h.value;
            if v.len < 6 {
                return 0;
            }
            if !ascii_eq_ci(v[..6], "basic ") {
                return 0;
            }
            let encoded = v[6..];
            var decoded: u8[256] = [0; 256];
            var dlen: i64 = 0;
            var idx: i64 = 0;
            while idx + 3 < encoded.len && dlen + 3 <= 256 {
                let c0 = b64_val(encoded[idx]);
                let c1 = b64_val(encoded[idx + 1]);
                if c0 < 0 || c1 < 0 {
                    break;
                }
                let e2 = encoded[idx + 2];
                let e3 = encoded[idx + 3];
                let c2 = if e2 == '=' { 0 } else { b64_val(e2) };
                let c3 = if e3 == '=' { 0 } else { b64_val(e3) };
                if c2 < 0 || c3 < 0 {
                    break;
                }
                let triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
                decoded[dlen] = ((triple >> 16) & 255) as u8;
                dlen += 1;
                if e2 != '=' {
                    decoded[dlen] = ((triple >> 8) & 255) as u8;
                    dlen += 1;
                }
                if e3 != '=' {
                    decoded[dlen] = (triple & 255) as u8;
                    dlen += 1;
                }
                idx += 4;
            }
            var user_len = dlen;
            for j in dlen {
                if decoded[j] == ':' {
                    user_len = j;
                    break;
                }
            }
            let copy_len = if user_len < out.len { user_len } else { out.len };
            for j in copy_len {
                out[j] = decoded[j];
            }
            return copy_len;
        }
    }
    return 0;
}

fn capture_http1_request_telemetry(hooks: HookState&, connection: Connection&,
    headers: const HeaderView[:]) {
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    let t .= hooks.access_telemetry[connection.slot];
    t.capture_mask = connection.access_selection.fields;
    t.http1_request_index = connection.request_generation as i64;
    t.request_id = connection.request_generation as i64;
    if (t.capture_mask & ACCESS_FIELD_U) != 0 {
        t.remote_user_bytes = decode_basic_auth_user(headers, t.remote_user);
    }
}
