namespace silly_client;

import forward_tokens;
import header_forwarding;
import proxy_types;
import request;
import tunnel.dial;
import tunnel.types;
import tunnel.ws_crypto;
import types;

fn tunnel_header_has_token(value: const u8[:], token: const u8[:]) -> bool {
    var start: i64 = 0;
    for i in value.len + 1 {
        if i < value.len && value[i] != ',' {
            continue;
        }
        var a = start;
        var b = i;
        while a < b && (value[a] == ' ' || value[a] == '\t') {
            a += 1;
        }
        while b > a && (value[b - 1] == ' ' || value[b - 1] == '\t') {
            b -= 1;
        }
        if tunnel_ascii_eq_ci(value[a..b], token) {
            return true;
        }
        start = i + 1;
    }
    return false;
}

fn is_ws_tunnel_request(request: const silly::Request&) -> bool {
    if request.method == "CONNECT" {
        return request.http_version == silly::HttpVersion.Http2
            && request.target.len > 0 && request.target[0] == '/';
    }
    if request.method != "GET" {
        return false;
    }
    let conn = silly::header(request, "Connection");
    let upg = silly::header(request, "Upgrade");
    return conn.present && upg.present && tunnel_header_has_token(conn.value, "upgrade")
        && tunnel_ascii_eq_ci(upg.value, "websocket");
}

fn is_tunnel_request(request: const silly::Request&) -> bool {
    if request.method == "CONNECT" {
        return true;
    }
    return is_ws_tunnel_request(request);
}

fn tunnel_skip_outgoing_header(name: const u8[:], is_ws: bool) -> bool {
    if request_name_equal(name, "Content-Length") || request_name_equal(name, "Transfer-Encoding")
        || request_name_equal(name, "Expect") {
        return true;
    }
    if is_ws && (request_name_equal(name, "Connection") || request_name_equal(name, "Upgrade")) {
        return true;
    }
    return false;
}

fn trim_ows(value: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = value.len;
    while a < b && (value[a] == ' ' || value[a] == '\t') {
        a += 1;
    }
    while b > a && (value[b - 1] == ' ' || value[b - 1] == '\t') {
        b -= 1;
    }
    return value[a..b];
}

fn append_raw_header(out: u8[..16384]&, name: const u8[:], value: const u8[:]) -> bool {
    let trimmed = trim_ows(value);
    if name.len + trimmed.len + 4 > out.cap - out.len {
        return false;
    }
    out.append(name);
    out.append(": ");
    out.append(trimmed);
    out.append("\r\n");
    return true;
}

fn append_ws_request_line(out: u8[..16384]&, request: const silly::Request&,
    options: ProxyOptions, target: TunnelTarget) -> ClientError {
    var req_path: u8[..2048] = [];
    if target.path.len > 1 {
        req_path.append(target.path);
    } else {
        var start = request.raw_suffix_start;
        if start < 0 || start > request.target.len {
            start = 0;
        }
        let suffix = request.target[start..];
        if suffix.len > 0 && suffix[0] == '/' {
            if suffix.len > req_path.cap {
                return ClientError.Limit;
            }
            req_path.append(suffix);
        } else if request.target.len > 0 && request.target[0] == '/' {
            if request.target.len > req_path.cap {
                return ClientError.Limit;
            }
            req_path.append(request.target);
        } else {
            req_path.append("/");
        }
    }
    if req_path.len + 15 > out.cap {
        return ClientError.Limit;
    }
    out.append("GET ");
    out.append(req_path);
    out.append(" HTTP/1.1\r\n");
    if options.host == ProxyHost.Target && !append_raw_header(out, "Host", target.authority) {
        return ClientError.Limit;
    }
    if !append_raw_header(out, "Connection", "Upgrade")
        || !append_raw_header(out, "Upgrade", "websocket") {
        return ClientError.Limit;
    }
    return ClientError.None;
}

fn append_connect_request_line(out: u8[..16384]&, request: const silly::Request&,
    options: ProxyOptions, target: TunnelTarget) -> ClientError {
    let auth = if request.target.len > 0 && request.target[0] != '/' { request.target } else { target.authority };
    if auth.len + 18 > out.cap { return ClientError.Limit; }
    out.append("CONNECT ");
    out.append(auth);
    out.append(" HTTP/1.1\r\n");
    if options.host == ProxyHost.Target && !append_raw_header(out, "Host", auth) { return ClientError.Limit; }
    return ClientError.None;
}

fn format_upstream_handshake(request: const silly::Request&, options: ProxyOptions,
    target: TunnelTarget, endpoints: silly::ForwardingEndpoints,
    route_rules: silly::HeaderRewriteProgram, ws_key_out: u8[..32]&) -> u8[..16384], ClientError {
    ws_key_out.clear();
    var forwarded = forward_request_headers(request, options.headers, ForwardPolicy {
        authorization: options.authorization, authorization_value: options.authorization_value,
        host: options.host, host_value: options.host_value, decoding: options.decoding,
        emit_via_header: options.emit_via_header,
        emit_x_forwarded_headers: options.emit_x_forwarded_headers,
        preserve_x_forwarded_proto: options.preserve_x_forwarded_proto,
        client_addr: endpoints.client_addr, route_header_rules: route_rules,
        header_rules: options.header_rules,
    });
    if forwarded.error != ClientError.None {
        return [], forwarded.error;
    }
    let is_ws = is_ws_tunnel_request(request);
    var out: u8[..16384] = [];
    if !is_ws {
        let cerr = append_connect_request_line(out, request, options, target);
        if cerr != ClientError.None {
            return [], cerr;
        }
    } else {
        let werr = append_ws_request_line(out, request, options, target);
        if werr != ClientError.None {
            return [], werr;
        }
    }
    var saw_ws_key = false;
    var saw_ws_ver = false;
    for index in forwarded.fields.len {
        let field = forward_header(forwarded, index);
        if tunnel_skip_outgoing_header(field.name, is_ws) {
            continue;
        }
        if is_ws && request_name_equal(field.name, "Sec-WebSocket-Key") {
            saw_ws_key = true;
            let trimmed_key = trim_ows(field.value);
            if trimmed_key.len <= ws_key_out.cap {
                ws_key_out.clear();
                ws_key_out.append(trimmed_key);
            }
        }
        if is_ws && request_name_equal(field.name, "Sec-WebSocket-Version") {
            saw_ws_ver = true;
        }
        if !append_raw_header(out, field.name, field.value) {
            return [], ClientError.Limit;
        }
    }
    if is_ws && !saw_ws_key {
        ws_key_out.append(ws_synthesize_key(request.target.len as u64 ^ (endpoints.client_addr.port as u64)));
        if !append_raw_header(out, "Sec-WebSocket-Key", ws_key_out) {
            return [], ClientError.Limit;
        }
        if !saw_ws_ver && !append_raw_header(out, "Sec-WebSocket-Version", "13") {
            return [], ClientError.Limit;
        }
    }
    if out.len + 2 > out.cap {
        return [], ClientError.Limit;
    }
    out.append("\r\n");
    return out, ClientError.None;
}

fn tunnel_io_write(dial: TunnelDialResult, data: const u8[:], deadline_ms: i64) -> ClientError {
    if dial.tls_session == 0 {
        return tunnel_write_raw_all(dial.descriptor, data, deadline_ms);
    }
    var sent: i64 = 0;
    while sent < data.len {
        let rc = silly_transport::silly_native_tls_write(dial.tls_provider, dial.tls_session,
            data[sent..]);
        if rc > 0 {
            sent += rc;
            continue;
        }
        if rc == -1 || rc == -2 {
            let interest = if rc == -1 {
                silly_transport::READ
            } else {
                silly_transport::WRITE
            };
            let waited = tunnel_wait_fd(dial.descriptor.fd, interest, deadline_ms);
            if waited == silly_transport::IoStatus.WouldBlock {
                return ClientError.Timeout;
            }
            if waited != silly_transport::IoStatus.Ready {
                return ClientError.Tls;
            }
            continue;
        }
        return ClientError.Tls;
    }
    return ClientError.None;
}

fn tunnel_io_read(dial: TunnelDialResult, buf: u8[:], deadline_ms: i64) -> i64, ClientError {
    while true {
        if dial.tls_session == 0 {
            let r = silly_transport::read(dial.descriptor, buf);
            if r.status == silly_transport::IoStatus.Ready {
                return r.count, ClientError.None;
            }
            if r.status == silly_transport::IoStatus.Closed {
                return 0, ClientError.None;
            }
            if r.status == silly_transport::IoStatus.Interrupted {
                continue;
            }
            if r.status == silly_transport::IoStatus.WouldBlock {
                let waited = tunnel_wait_fd(dial.descriptor.fd, silly_transport::READ, deadline_ms);
                if waited == silly_transport::IoStatus.WouldBlock {
                    return -1, ClientError.Timeout;
                }
                if waited != silly_transport::IoStatus.Ready {
                    return -1, ClientError.Connect;
                }
                continue;
            }
            return -1, ClientError.Connect;
        } else {
            let rc = silly_transport::silly_native_tls_read(dial.tls_provider, dial.tls_session, buf);
            if rc > 0 {
                return rc, ClientError.None;
            }
            if rc == -3 {
                return 0, ClientError.None;
            }
            if rc == -1 || rc == -2 {
                let interest = if rc == -1 {
                    silly_transport::READ
                } else {
                    silly_transport::WRITE
                };
                let waited = tunnel_wait_fd(dial.descriptor.fd, interest, deadline_ms);
                if waited == silly_transport::IoStatus.WouldBlock {
                    return -1, ClientError.Timeout;
                }
                if waited != silly_transport::IoStatus.Ready {
                    return -1, ClientError.Tls;
                }
                continue;
            }
            return -1, ClientError.Tls;
        }
    }
    return -1, ClientError.Connect;
}

fn parse_upstream_status_line(raw: const u8[:], res: TunnelHandshakeResult&) -> i64 {
    var line_end: i64 = -1;
    var i: i64 = 0;
    while i + 1 < raw.len {
        if raw[i] == '\r' && raw[i + 1] == '\n' {
            line_end = i;
            break;
        }
        i += 1;
    }
    if line_end < 12 || raw[..7] != "HTTP/1." {
        return -1;
    }
    var sp: i64 = 0;
    while sp < line_end && raw[sp] != ' ' {
        sp += 1;
    }
    if sp + 4 > line_end {
        return -1;
    }
    var status: i32 = 0;
    for ch in raw[sp + 1..sp + 4] {
        if ch < '0' || ch > '9' {
            return -1;
        }
        status = status * 10 + (ch - '0') as i32;
    }
    res.status = status;
    return line_end;
}

fn parse_upstream_head(raw: const u8[:], res: TunnelHandshakeResult&) -> bool {
    let line_end = parse_upstream_status_line(raw, res);
    if line_end < 0 {
        return false;
    }
    var pos = line_end + 2;
    while pos + 1 < raw.len {
        if raw[pos] == '\r' && raw[pos + 1] == '\n' {
            break;
        }
        var next_end = pos;
        while next_end + 1 < raw.len && !(raw[next_end] == '\r' && raw[next_end + 1] == '\n') {
            next_end += 1;
        }
        var colon = pos;
        while colon < next_end && raw[colon] != ':' {
            colon += 1;
        }
        if colon <= pos || colon >= next_end {
            return false;
        }
        let name = raw[pos..colon];
        var vstart = colon + 1;
        while vstart < next_end && (raw[vstart] == ' ' || raw[vstart] == '\t') {
            vstart += 1;
        }
        var vend = next_end;
        while vend > vstart && (raw[vend - 1] == ' ' || raw[vend - 1] == '\t') {
            vend -= 1;
        }
        let val = raw[vstart..vend];
        if res.fields.len < res.fields.cap
            && name.len + val.len <= res.header_bytes.cap - res.header_bytes.len {
            let ns = res.header_bytes.len;
            res.header_bytes.append(name);
            let vs = res.header_bytes.len;
            res.header_bytes.append(val);
            res.fields.push(silly::HeaderField {
                name_start: ns,
                name_bytes: name.len,
                value_start: vs,
                value_bytes: val.len,
            });
        }
        pos = next_end + 2;
    }
    return true;
}

fn find_hs_header(res: TunnelHandshakeResult&, name: const u8[:]) -> const u8[:], bool {
    for i in res.fields.len {
        let view = silly::header_view(res.fields, res.header_bytes, i);
        if request_name_equal(view.name, name) {
            return view.value, true;
        }
    }
    return "", false;
}

fn parse_decimal_len(text: const u8[:]) -> i64 {
    if text.len == 0 || text.len > 12 {
        return -1;
    }
    var v: i64 = 0;
    for ch in text {
        if ch < '0' || ch > '9' {
            return -1;
        }
        v = v * 10 + (ch - '0') as i64;
    }
    return v;
}

fn read_fallback_body(dial: TunnelDialResult, res: TunnelHandshakeResult&, deadline_ms: i64) {
    let cl_val, has_cl = find_hs_header(res, "Content-Length");
    let te_val, has_te = find_hs_header(res, "Transfer-Encoding");
    var chunk: u8[4096] = [0; 4096];
    if has_cl {
        let target_len = parse_decimal_len(cl_val);
        if target_len <= 0 {
            return;
        }
        let want = min(target_len, res.body.cap);
        while res.body.len < want {
            let take = min(chunk.len, want - res.body.len);
            let n, err = tunnel_io_read(dial, chunk[..take], deadline_ms);
            if err != ClientError.None || n <= 0 {
                break;
            }
            res.body.append(chunk[..n]);
        }
        return;
    }
    if has_te && tunnel_header_has_token(te_val, "chunked") {
        return;
    }
    while res.body.len < res.body.cap {
        let take = min(chunk.len, res.body.cap - res.body.len);
        let n, err = tunnel_io_read(dial, chunk[..take], deadline_ms);
        if err != ClientError.None || n <= 0 {
            break;
        }
        res.body.append(chunk[..n]);
    }
}

fn read_upstream_head_bytes(dial: TunnelDialResult, raw_head: u8[..16384]&, deadline_ms: i64) -> ClientError {
    var byte_buf: u8[1] = [0];
    while raw_head.len < raw_head.cap {
        let n, rerr = tunnel_io_read(dial, byte_buf, deadline_ms);
        if rerr != ClientError.None {
            return rerr;
        }
        if n == 0 {
            return ClientError.Invalid;
        }
        raw_head.push(byte_buf[0]);
        let l = raw_head.len;
        if l >= 4 && raw_head[l - 4] == '\r' && raw_head[l - 3] == '\n'
            && raw_head[l - 2] == '\r' && raw_head[l - 1] == '\n' {
            return ClientError.None;
        }
    }
    return ClientError.None;
}

fn perform_upstream_handshake(dial: TunnelDialResult, req_bytes: const u8[:], is_ws: bool,
    ws_key: const u8[:], io_timeout_ms: i64) -> TunnelHandshakeResult {
    let deadline_ms = silly_transport::monotonic_ms().count + (if io_timeout_ms > 0 { io_timeout_ms } else { 30000 });
    let werr = tunnel_io_write(dial, req_bytes, deadline_ms);
    if werr != ClientError.None {
        return TunnelHandshakeResult { error: werr, .. };
    }
    var raw_head: u8[..16384] = [];
    let rerr = read_upstream_head_bytes(dial, raw_head, deadline_ms);
    if rerr != ClientError.None {
        return TunnelHandshakeResult { error: rerr, .. };
    }
    var res = TunnelHandshakeResult { .. };
    if !parse_upstream_head(raw_head, res) {
        res.error = ClientError.Invalid;
        return res;
    }
    if is_ws {
        if res.status == 101 {
            let upg, has_upg = find_hs_header(res, "Upgrade");
            let conn, has_conn = find_hs_header(res, "Connection");
            let acc, has_acc = find_hs_header(res, "Sec-WebSocket-Accept");
            if !has_upg || !tunnel_ascii_eq_ci(upg, "websocket") || !has_conn
                || !tunnel_header_has_token(conn, "upgrade") || !has_acc
                || !ws_verify_accept(ws_key, acc) {
                res.error = ClientError.Invalid;
                return res;
            }
            res.ok = true;
            res.is_tunnel = true;
            return res;
        }
        read_fallback_body(dial, res, deadline_ms);
        res.ok = true;
        res.is_tunnel = false;
        return res;
    }
    if res.status >= 200 && res.status < 300 {
        res.ok = true;
        res.is_tunnel = true;
        return res;
    }
    read_fallback_body(dial, res, deadline_ms);
    res.ok = true;
    res.is_tunnel = false;
    return res;
}
