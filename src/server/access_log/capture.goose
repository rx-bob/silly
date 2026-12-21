namespace silly;

import std;

import src.http.parser.http_head_types;
import src.http3.wire.priority;
import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.request.headers.header_index;
import src.request.headers.headers;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;
import src.server.proxy_protocol.address;
import src.server.proxy_protocol.types;
import src.transport.transport;

fn reset_slot_access_telemetry(hooks: HookState&, slot: i64) {
    if slot < 0 || slot >= hooks.access_telemetry.len {
        return;
    }
    let conn_id = hooks.access_telemetry[slot].connection_id;
    let tls = hooks.access_telemetry[slot].tls;
    reset_access_telemetry(hooks.access_telemetry[slot]);
    hooks.access_telemetry[slot].connection_id = conn_id;
    hooks.access_telemetry[slot].tls = tls;
}

fn b64_val(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' {
        return c - 'A';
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
        let ca = if a[i] >= 'A' && a[i] <= 'Z' {
            a[i] + 32
        } else {
            a[i]
        };
        let cb = if b[i] >= 'A' && b[i] <= 'Z' {
            b[i] + 32
        } else {
            b[i]
        };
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
                let c2 = if e2 == '=' {
                    0
                } else {
                    b64_val(e2)
                };
                let c3 = if e3 == '=' {
                    0
                } else {
                    b64_val(e3)
                };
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
            let copy_len = if user_len < out.len {
                user_len
            } else {
                out.len
            };
            for j in copy_len {
                out[j] = decoded[j];
            }
            return copy_len;
        }
    }
    return 0;
}

fn copy_telemetry_bytes(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len < dst.len {
        src.len
    } else {
        dst.len
    };
    for i in n {
        dst[i] = src[i];
    }
    return n;
}

fn capture_http1_uri_and_headers(t: AccessTelemetry&, connection: Connection&,
    parsed: const ParsedHead&, index: HeaderIndexEntry[:], headers: const HeaderView[:],
    mask: i64) {
        if (mask & ACCESS_CAP_URI_PARTS) != 0 {
            var q_idx: i64 = -1;
            for i in parsed.target.len {
                if parsed.target[i] == '?' {
                    q_idx = i;
                    break;
                }
            }
            if q_idx >= 0 {
                t.url_path_bytes = copy_telemetry_bytes(t.url_path, parsed.target[..q_idx]);
                t.query_bytes = copy_telemetry_bytes(t.query, parsed.target[q_idx..]);
            } else {
                t.url_path_bytes = copy_telemetry_bytes(t.url_path, parsed.target);
                t.query_bytes = 0;
            }
        }
        if (mask & ACCESS_CAP_HDR_BYTES) != 0 {
            t.request_header_bytes = parsed.head_bytes;
            t.request_header_count = index.len;
            var text_bytes: i64 = 0;
            for h in headers {
                text_bytes += h.name.len + h.value.len;
            }
            t.request_header_text_bytes = text_bytes;
            t.request_body_bytes = connection.received_bytes;
        }
        if (mask & ACCESS_CAP_EXT_PRIORITY) != 0 {
            for h in headers {
                if h.name.len == 8 && ascii_eq_ci(h.name, "priority") {
                    let pri = http3_wire::h3_parse_priority_field(h.value);
                    var n: i64 = 0;
                    t.h2.extensible_priorities[n] = 'u';
                    n += 1;
                    t.h2.extensible_priorities[n] = '=';
                    n += 1;
                    t.h2.extensible_priorities[n] = ('0' + pri.urgency) as u8;
                    n += 1;
                    if pri.incremental {
                        t.h2.extensible_priorities[n] = ',';
                        n += 1;
                        t.h2.extensible_priorities[n] = ' ';
                        n += 1;
                        t.h2.extensible_priorities[n] = 'i';
                        n += 1;
                    }
                    t.h2.extensible_priorities_bytes = n;
                    break;
                }
            }
        }
    }

fn capture_http1_request_telemetry(hooks: HookState&, connection: Connection&,
    parsed: const ParsedHead&, index: HeaderIndexEntry[:], headers: const HeaderView[:],
    canonical_host: const u8[:]) {
        if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
            return;
        }
        let t .= hooks.access_telemetry[connection.slot];
        let mask = connection.access_selection.fields;
        t.capture_mask = mask;
        t.http1_request_index = connection.request_generation as i64;
        t.request_id = connection.request_generation as i64;
        if (mask & ACCESS_FIELD_U) != 0 {
            t.remote_user_bytes = decode_basic_auth_user(headers, t.remote_user);
        }
        if (mask & (ACCESS_CAP_LOCAL_ADDR | ACCESS_CAP_PORTS)) != 0 {
            let local_addr = if connection.dst_addr.origin != PeerOrigin.None {
                connection.dst_addr
            } else {
                capture_os_local(connection.socket)
            };
            if (mask & ACCESS_CAP_LOCAL_ADDR) != 0 && local_addr.text.len > 0 {
                t.local_addr_bytes = copy_telemetry_bytes(t.local_addr, local_addr.text);
            }
            if (mask & ACCESS_CAP_PORTS) != 0 {
                t.local_port = local_addr.port;
                let remote_addr = if connection.client_addr.origin != PeerOrigin.None {
                    connection.client_addr
                } else {
                    capture_os_peer(connection.socket)
                };
                t.remote_port = remote_addr.port;
            }
        }
        if (mask & ACCESS_CAP_PROTOCOL) != 0 {
            let proto = if connection.http_minor == 0 {
                "HTTP/1.0"
            } else {
                "HTTP/1.1"
            };
            t.protocol_bytes = copy_telemetry_bytes(t.protocol, proto);
        }
        if (mask & ACCESS_CAP_HOST_NAME) != 0 && canonical_host.len > 0 {
            t.host_name_bytes = copy_telemetry_bytes(t.host_name, canonical_host);
        }
        capture_http1_uri_and_headers(t, connection, parsed, index, headers, mask);
    }

fn capture_http1_request_start_timing(hooks: HookState&, connection: Connection&) {
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    let t .= hooks.access_telemetry[connection.slot];
    let mask = connection.access_selection.fields;
    if (mask & ACCESS_CAP_TIMING) != 0 {
        let now_us = silly_transport::silly_native_access_clock();
        t.timing.request_us = now_us;
        if t.timing.accepted_us < 0 {
            t.timing.accepted_us = now_us;
        }
    }
    if (mask & ACCESS_CAP_TIME_FMT) != 0 {
        t.timing.wall_us = silly_transport::silly_native_access_wall_us();
    }
}

fn capture_http1_head_timing(hooks: HookState&, connection: Connection&) {
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    if (connection.access_selection.fields & ACCESS_CAP_TIMING) == 0 {
        return;
    }
    let t .= hooks.access_telemetry[connection.slot];
    let now_us = silly_transport::silly_native_access_clock();
    t.timing.head_us = if now_us >= t.timing.request_us {
        now_us
    } else {
        t.timing.request_us
    };
}

fn capture_http1_body_timing(hooks: HookState&, connection: Connection&) {
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    if (connection.access_selection.fields & ACCESS_CAP_TIMING) == 0 {
        return;
    }
    let t .= hooks.access_telemetry[connection.slot];
    let now_us = silly_transport::silly_native_access_clock();
    t.timing.body_us = if now_us >= t.timing.head_us {
        now_us
    } else {
        t.timing.head_us
    };
}

fn capture_http1_completion_telemetry(hooks: HookState&, connection: Connection&) {
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    let t .= hooks.access_telemetry[connection.slot];
    if (t.capture_mask & ACCESS_CAP_HDR_BYTES) != 0 {
        t.request_body_bytes = connection.received_bytes;
    }
    if (t.capture_mask & ACCESS_CAP_TCP_INFO) != 0 {
        var stats: i64[1] = [-1];
        t.cc_name_bytes = silly_transport::access_tcp_info(connection.socket.fd, t.cc_name, stats);
        t.delivery_rate = stats[0];
    }
    if (t.capture_mask & ACCESS_CAP_TIMING) != 0 {
        let now_us = silly_transport::silly_native_access_clock();
        let floor_us = if t.timing.final_us >= 0 {
            t.timing.final_us
        } else {
            t.timing.request_us
        };
        t.timing.terminal_us = if now_us >= floor_us {
            now_us
        } else {
            floor_us
        };
    }
}
