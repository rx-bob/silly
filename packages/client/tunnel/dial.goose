namespace silly_client;

import native;
import proxy_protocol_v1;
import proxy_types;
import tunnel.lease;
import tunnel.types;
import types;

fn tunnel_ascii_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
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

fn parse_tunnel_port(text: const u8[:]) -> i32, bool {
    if text.len == 0 || text.len > 5 {
        return 0, false;
    }
    var val: i64 = 0;
    for ch in text {
        if ch < '0' || ch > '9' {
            return 0, false;
        }
        val = val * 10 + (ch - '0');
    }
    if val < 1 || val > 65535 {
        return 0, false;
    }
    return val as i32, true;
}

fn parse_tunnel_authority(auth: const u8[:], target: TunnelTarget&) -> bool {
    if auth.len == 0 || auth.len > target.authority.cap {
        return false;
    }
    target.authority.clear();
    target.authority.append(auth);
    if auth[0] == '[' {
        var close: i64 = -1;
        for i in auth.len {
            if auth[i] == ']' {
                close = i;
                break;
            }
        }
        if close <= 1 {
            return false;
        }
        let host = auth[1..close];
        if host.len > target.host.cap {
            return false;
        }
        target.host.clear();
        target.host.append(host);
        if close + 1 < auth.len {
            if auth[close + 1] != ':' {
                return false;
            }
            let port, ok = parse_tunnel_port(auth[close + 2..]);
            if !ok {
                return false;
            }
            target.port = port;
        }
        return true;
    }
    var colon: i64 = -1;
    for i in auth.len {
        if auth[i] == ':' {
            colon = i;
            break;
        }
    }
    if colon >= 0 {
        if colon == 0 || colon > target.host.cap {
            return false;
        }
        target.host.clear();
        target.host.append(auth[..colon]);
        let port, ok = parse_tunnel_port(auth[colon + 1..]);
        if !ok {
            return false;
        }
        target.port = port;
        return true;
    }
    if auth.len > target.host.cap {
        return false;
    }
    target.host.clear();
    target.host.append(auth);
    return true;
}

fn append_tunnel_path(target: TunnelTarget&, tail: const u8[:]) -> bool {
    if tail.len == 0 {
        target.path.append("/");
        return true;
    }
    if tail[0] == '?' {
        if tail.len + 1 > target.path.cap {
            return false;
        }
        target.path.append("/");
        target.path.append(tail);
        return true;
    }
    if tail.len > target.path.cap {
        return false;
    }
    target.path.append(tail);
    return true;
}

fn parse_tunnel_unix_target(rest: const u8[:], unix_path: const u8[:], target: TunnelTarget&) -> bool {
    var path_tail = rest;
    if unix_path.len > 0 {
        if unix_path.len > target.unix_path.cap {
            return false;
        }
        target.unix_path.append(unix_path);
        var slash: i64 = 0;
        while slash < rest.len && rest[slash] != '/' && rest[slash] != '?' {
            slash += 1;
        }
        path_tail = rest[slash..];
    } else {
        var close: i64 = -1;
        for i in rest.len {
            if rest[i] == ']' {
                close = i;
                break;
            }
        }
        if close <= 6 || close - 6 > target.unix_path.cap {
            return false;
        }
        target.unix_path.append(rest[6..close]);
        path_tail = rest[close + 1..];
    }
    target.is_unix = true;
    target.host.append("localhost");
    target.authority.append("localhost");
    return append_tunnel_path(target, path_tail);
}

fn parse_tunnel_target(url: const u8[:], unix_path: const u8[:]) -> TunnelTarget, bool {
    var target = TunnelTarget {
    };
    var pos: i64 = 0;
    if url.len >= 7 && tunnel_ascii_eq_ci(url[..7], "http://") {
        pos = 7;
        target.port = 80;
    } else if url.len >= 8 && tunnel_ascii_eq_ci(url[..8], "https://") {
        pos = 8;
        target.is_tls = true;
        target.port = 443;
    } else if url.len >= 5 && tunnel_ascii_eq_ci(url[..5], "ws://") {
        pos = 5;
        target.is_ws = true;
        target.port = 80;
    } else if url.len >= 6 && tunnel_ascii_eq_ci(url[..6], "wss://") {
        pos = 6;
        target.is_tls = true;
        target.is_ws = true;
        target.port = 443;
    } else {
        return target, false;
    }
    let rest = url[pos..];
    if rest.len == 0 {
        return target, false;
    }
    if unix_path.len > 0 || (rest.len >= 6 && rest[..6] == "[unix:") {
        let ok = parse_tunnel_unix_target(rest, unix_path, target);
        return target, ok;
    }
    var auth_end: i64 = 0;
    while auth_end < rest.len && rest[auth_end] != '/' && rest[auth_end] != '?' {
        auth_end += 1;
    }
    if !parse_tunnel_authority(rest[..auth_end], target) {
        return target, false;
    }
    let ok = append_tunnel_path(target, rest[auth_end..]);
    return target, ok;
}

fn tunnel_wait_fd(fd: i32, interest: i64, deadline_ms: i64) -> silly_transport::IoStatus {
    var fds: i32[1] = [fd];
    var interests: i32[1] = [interest as i32];
    var events: i32[1] = [0];
    while true {
        let now = silly_transport::monotonic_ms().count;
        let rem = deadline_ms - now;
        if rem <= 0 {
            return silly_transport::IoStatus.WouldBlock;
        }
        let wait_ms = if rem > 1000 {
            1000 as i32
        } else {
            rem as i32
        };
        let polled = silly_transport::poll(fds, interests, events, wait_ms);
        if polled.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        if polled.status != silly_transport::IoStatus.Ready {
            return polled.status;
        }
        if polled.count > 0 {
            if (events[0] & silly_transport::ERROR) != 0 {
                return silly_transport::IoStatus.SystemError;
            }
            return silly_transport::IoStatus.Ready;
        }
    }
    return silly_transport::IoStatus.WouldBlock;
}

fn tunnel_finish_async_connect(opened: silly_transport::OpenResult,
    deadline_ms: i64) -> silly_transport::Descriptor, ClientError {
        var desc = opened.descriptor;
        if opened.status == silly_transport::IoStatus.Ready {
            return desc, ClientError.None;
        }
        if opened.status != silly_transport::IoStatus.WouldBlock {
            return silly_transport::Descriptor {
            }, ClientError.Connect;
        }
        while true {
            let waited = tunnel_wait_fd(desc.fd, silly_transport::WRITE, deadline_ms);
            if waited == silly_transport::IoStatus.WouldBlock {
                let _ = silly_transport::close(desc);
                return silly_transport::Descriptor {
                }, ClientError.Timeout;
            }
            if waited != silly_transport::IoStatus.Ready {
                let _ = silly_transport::close(desc);
                return silly_transport::Descriptor {
                }, ClientError.Connect;
            }
            let fin = silly_transport::finish_connect(desc);
            if fin.status == silly_transport::IoStatus.Ready {
                return desc, ClientError.None;
            }
            if fin.status != silly_transport::IoStatus.WouldBlock
                && fin.status != silly_transport::IoStatus.Interrupted {
                    let _ = silly_transport::close(desc);
                    return silly_transport::Descriptor {
                    }, ClientError.Connect;
            }
        }
        return silly_transport::Descriptor {
        }, ClientError.Connect;
    }

fn tunnel_write_raw_all(desc: silly_transport::Descriptor, data: const u8[:],
    deadline_ms: i64) -> ClientError {
        var sent: i64 = 0;
        while sent < data.len {
            let wrote = silly_transport::write_parts(desc, data[sent..], "");
            if wrote.status == silly_transport::IoStatus.Ready {
                sent += wrote.count;
                continue;
            }
            if wrote.status == silly_transport::IoStatus.Interrupted {
                continue;
            }
            if wrote.status == silly_transport::IoStatus.WouldBlock {
                let waited = tunnel_wait_fd(desc.fd, silly_transport::WRITE, deadline_ms);
                if waited == silly_transport::IoStatus.WouldBlock {
                    return ClientError.Timeout;
                }
                if waited != silly_transport::IoStatus.Ready {
                    return ClientError.Connect;
                }
                continue;
            }
            return ClientError.Connect;
        }
        return ClientError.None;
    }

fn tunnel_connect_socket(target: TunnelTarget, deadline_ms: i64) -> silly_transport::Descriptor,
ClientError {
    if target.is_unix {
        let opened = silly_transport::connect_unix(target.unix_path);
        return tunnel_finish_async_connect(opened, deadline_ms);
    }
    let plan = silly_transport::resolve_endpoints(target.host, target.port, true);
    if !plan.ready || plan.endpoints.len == 0 {
        return silly_transport::Descriptor {
        }, ClientError.Connect;
    }
    var last_err = ClientError.Connect;
    var ip_buf: u8[64] = [0; 64];
    for ep in plan.endpoints {
        var addr = ep.address;
        let ip_len = silly_transport::silly_native_endpoint_text(ep.family, addr, ip_buf);
        if ip_len <= 0 {
            continue;
        }
        let opened = silly_transport::connect(ip_buf[..ip_len], ep.port);
        let desc, err = tunnel_finish_async_connect(opened, deadline_ms);
        if err == ClientError.None {
            return desc, ClientError.None;
        }
        last_err = err;
    }
    return silly_transport::Descriptor {
    }, last_err;
}

fn tunnel_release_dial(dial: TunnelDialResult&) {
    if dial.tls_session != 0 {
        silly_transport::silly_native_tls_release(dial.tls_provider, dial.tls_session);
        dial.tls_session = 0;
    }
    if dial.tls_context != 0 {
        silly_transport::silly_native_tls_context_release(dial.tls_provider, dial.tls_context);
        dial.tls_context = 0;
    }
    let _ = silly_transport::close(dial.descriptor);
    dial.ok = false;
}

fn dial_tunnel_tls(result: TunnelDialResult&, options: ProxyOptions, deadline_ms: i64) -> bool {
    let resolved_tls = resolve_override_tls_options(options.tls);
    if !resolved_tls.ok {
        tunnel_release_dial(result);
        result.error = resolved_tls.error;
        return false;
    }
    let verify_flag: i64 = if resolved_tls.policy.verify_peer == UpstreamTlsVerify.Skip {
        0
    } else {
        1
    };
    var dispatch_out: i64[2] = [0, 0];
    if silly_client_tunnel_tls_dispatch(result.target.host, resolved_tls.policy.ca_file, verify_flag,
        dispatch_out) <= 0 || dispatch_out[0] == 0 || dispatch_out[1] == 0 {
            tunnel_release_dial(result);
            result.error = ClientError.Tls;
            return false;
        }
    result.tls_provider = dispatch_out[0];
    result.tls_context = dispatch_out[1];
    result.tls_session = silly_transport::create_tls_session(result.tls_provider, result.tls_context,
        result.descriptor.fd);
    if result.tls_session == 0 {
        tunnel_release_dial(result);
        result.error = ClientError.Tls;
        return false;
    }
    while true {
        let rc = silly_transport::silly_native_tls_handshake(result.tls_provider, result.tls_session);
        if rc > 0 {
            return true;
        }
        if rc == -1 || rc == -2 {
            let interest = if rc == -1 {
                silly_transport::READ
            } else {
                silly_transport::WRITE
            };
            let waited = tunnel_wait_fd(result.descriptor.fd, interest, deadline_ms);
            if waited == silly_transport::IoStatus.WouldBlock {
                tunnel_release_dial(result);
                result.error = ClientError.Timeout;
                return false;
            }
            if waited != silly_transport::IoStatus.Ready {
                tunnel_release_dial(result);
                result.error = ClientError.Tls;
                return false;
            }
            continue;
        }
        tunnel_release_dial(result);
        result.error = ClientError.Tls;
        return false;
    }
    return true;
}

fn dial_tunnel_target(target: TunnelTarget, options: ProxyOptions,
    endpoints: silly::ForwardingEndpoints, timeout_ms: i64) -> TunnelDialResult {
        let deadline_ms = silly_transport::monotonic_ms().count + timeout_ms;
        var desc, err = tunnel_connect_socket(target, deadline_ms);
        if err != ClientError.None {
            return TunnelDialResult {
                error: err,
                target: target,
                ..
            };
        }
        if options.proxy_protocol {
            let pp = format_proxy_v1_header(endpoints.client_addr, endpoints.dst_addr);
            let werr = tunnel_write_raw_all(desc, pp, deadline_ms);
            if werr != ClientError.None {
                let _ = silly_transport::close(desc);
                return TunnelDialResult {
                    error: werr,
                    target: target,
                    ..
                };
            }
        }
        var result = TunnelDialResult {
            ok: true,
            descriptor: desc,
            target: target,
            ..
        };
        if target.is_tls {
            let _ = dial_tunnel_tls(result, options, deadline_ms);
        }
        return result;
    }

fn dial_tunnel_with_pool(options: ProxyOptions, endpoints: silly::ForwardingEndpoints,
    lease: TunnelLeaseState&) -> TunnelDialResult {
        let timeout_ms = if options.tunnel_io_timeout_ms > 0 {
            options.tunnel_io_timeout_ms
        } else {
            30000
        };
        let pool = options.pool;
        if pool {
            if options.target_url.len > 0 || pool.epoch != options.client.epoch || pool.id <= 0 {
                return TunnelDialResult {
                    error: ClientError.Invalid,
                    ..
                };
            }
            lease.epoch = pool.epoch;
            lease.pool_id = pool.id;
            var url_buf: u8[..2048] = [];
            var unix_buf: u8[..256] = [];
            var last_err = ClientError.Connect;
            while tunnel_pool_reserve(lease, url_buf, unix_buf) {
                let target, ok = parse_tunnel_target(url_buf, unix_buf);
                if !ok {
                    tunnel_pool_retry_release(lease);
                    last_err = ClientError.Invalid;
                    continue;
                }
                let dial = dial_tunnel_target(target, options, endpoints, timeout_ms);
                if dial.ok {
                    return dial;
                }
                last_err = dial.error;
                tunnel_pool_retry_release(lease);
            }
            return TunnelDialResult {
                error: last_err,
                ..
            };
        }
        let target, ok = parse_tunnel_target(options.target_url, "");
        if !ok {
            return TunnelDialResult {
                error: ClientError.Invalid,
                ..
            };
        }
        return dial_tunnel_target(target, options, endpoints, timeout_ms);
    }
