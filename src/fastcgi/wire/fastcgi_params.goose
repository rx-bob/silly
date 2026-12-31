namespace silly;

import .fastcgi_encode;
import .fastcgi_wire_types;
import src.files.custom_handler.script_split;
import src.policy.header_rewrite.header_rewrite_types;
import src.policy.request_env.request_env_types;
import src.request.forms.request;
import src.server.proxy_protocol.types;

fn fcgi_ascii_upper(b: u8) -> u8 {
    return if b >= 'a' && b <= 'z' {
        b - 32
    } else {
        b
    };
}

fn fcgi_bytes_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in 0..a.len {
        if fcgi_ascii_upper(a[i]) != fcgi_ascii_upper(b[i]) {
            return false;
        }
    }
    return true;
}

fn fcgi_write_u64_ascii(out: u8[..32]&, val: i64) {
    out.clear();
    if val == 0 {
        out.push('0');
        return;
    }
    var tmp: u8[..32] = [];
    var v = val;
    while v > 0 {
        tmp.push(('0' + (v % 10)) as u8);
        v = v / 10;
    }
    var i = tmp.len - 1;
    while i >= 0 {
        out.push(tmp[i]);
        i -= 1;
    }
}

fn fcgi_emit_param(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    env: RequestEnvView,
    name: const u8[:],
    value: const u8[:]
) -> FcgiError {
    if request_env_get(env, name).present {
        return FcgiError.None;
    }
    return if fcgi_write_nvp(buf, name, value) {
        FcgiError.None
    } else {
        FcgiError.ParamsLimit
    };
}

fn fcgi_query_string(target: const u8[:]) -> const u8[:] {
    for i in 0..target.len {
        if target[i] == '?' {
            return target[i + 1..target.len];
        }
    }
    return "";
}

fn fcgi_server_protocol(ver: HttpVersion) -> const u8[:] {
    match ver {
        Http10 => {
            return "HTTP/1.0";
        },
        Http11 => {
            return "HTTP/1.1";
        },
        Http2 => {
            return "HTTP/2.0";
        },
        Http3 => {
            return "HTTP/3.0";
        },
    }
}

fn fcgi_split_host_port(
    host: const u8[:],
    out_name: u8[..256]&,
    out_port: u8[..32]&
) {
    out_name.clear();
    out_port.clear();
    if host.len == 0 {
        return;
    }
    if host[0] == '[' {
        var close_idx: i64 = -1;
        for i in 1..host.len {
            if host[i] == ']' {
                close_idx = i;
                break;
            }
        }
        if close_idx > 0 {
            for i in 0..close_idx + 1 {
                if out_name.len < 256 {
                    out_name.push(host[i]);
                }
            }
            if close_idx + 2 <= host.len && host[close_idx + 1] == ':' {
                for i in(close_idx + 2)..host.len {
                    if out_port.len < 16 {
                        out_port.push(host[i]);
                    }
                }
            }
            return;
        }
    }
    var colon_idx: i64 = -1;
    for i in 0..host.len {
        if host[i] == ':' {
            colon_idx = i;
            break;
        }
    }
    if colon_idx >= 0 {
        for i in 0..colon_idx {
            if out_name.len < 256 {
                out_name.push(host[i]);
            }
        }
        for i in(colon_idx + 1)..host.len {
            if out_port.len < 16 {
                out_port.push(host[i]);
            }
        }
    } else {
        for b in host {
            if out_name.len < 256 {
                out_name.push(b);
            }
        }
    }
}

fn fcgi_find_header_ci(request: Request, name: const u8[:]) -> FieldValue {
    for h in request.headers {
        if fcgi_bytes_eq_ci(h.name, name) {
            return FieldValue {
                present: true,
                value: h.value
            };
        }
    }
    return FieldValue {
    };
}

fn fcgi_build_http_header_name(
    raw_name: const u8[:],
    http_name: u8[..264]&
) -> FcgiError {
    http_name.clear();
    for b in "HTTP_" {
        http_name.push(b);
    }
    for b in raw_name {
        if http_name.len >= 264 {
            return FcgiError.ParamsLimit;
        }
        if b == '-' {
            http_name.push('_');
        } else {
            http_name.push(fcgi_ascii_upper(b));
        }
    }
    return FcgiError.None;
}

fn fcgi_join_header_values(
    request: Request,
    start_idx: i64,
    hdr_name: const u8[:],
    joined: u8[..8192]&
) -> FcgiError {
    let is_cookie = fcgi_bytes_eq_ci(hdr_name, "cookie");
    joined.clear();
    var first = true;
    for k in start_idx..request.headers.len {
        if fcgi_bytes_eq_ci(request.headers[k].name, hdr_name) {
            if !first {
                if joined.len + 2 > 8192 {
                    return FcgiError.ParamsLimit;
                }
                joined.push(if is_cookie {
                    ';'
                } else {
                    ','
                });
                joined.push(' ');
            }
            let val = request.headers[k].value;
            if joined.len + val.len > 8192 {
                return FcgiError.ParamsLimit;
            }
            for vb in val {
                joined.push(vb);
            }
            first = false;
        }
    }
    return FcgiError.None;
}

fn fcgi_emit_http_headers(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    request: Request,
    env: RequestEnvView,
    effective_host: const u8[:]
) -> FcgiError {
    var http_name: u8[..264] = [];
    var joined: u8[..8192] = [];
    if effective_host.len > 0 {
        let host_err = fcgi_emit_param(buf, env, "HTTP_HOST", effective_host);
        if host_err != FcgiError.None {
            return host_err;
        }
    }
    for i in 0..request.headers.len {
        let h = request.headers[i];
        if fcgi_bytes_eq_ci(h.name, "content-type")
            || fcgi_bytes_eq_ci(h.name, "content-length")
            || fcgi_bytes_eq_ci(h.name, "proxy")
            || fcgi_name_has_underscore(h.name)
            || (effective_host.len > 0 && fcgi_bytes_eq_ci(h.name, "host")) {
                continue;
        }
        var seen = false;
        for j in 0..i {
            if fcgi_bytes_eq_ci(request.headers[j].name, h.name) {
                seen = true;
                break;
            }
        }
        if seen {
            continue;
        }
        var err = fcgi_build_http_header_name(h.name, http_name);
        if err != FcgiError.None {
            return err;
        }
        err = fcgi_join_header_values(request, i, h.name, joined);
        if err != FcgiError.None {
            return err;
        }
        err = fcgi_emit_param(buf, env, http_name[0..http_name.len], joined[0..joined.len]);
        if err != FcgiError.None {
            return err;
        }
    }
    return FcgiError.None;
}

fn fcgi_resolve_server_host_port(
    request: Request,
    endpoints: ForwardingEndpoints,
    effective_host: const u8[:],
    srv_name: u8[..256]&,
    srv_port: u8[..32]&
) {
    let host_src = if effective_host.len > 0 {
        effective_host
    } else {
        request.host
    };
    fcgi_split_host_port(host_src, srv_name, srv_port);
    if srv_name.len == 0 {
        for b in endpoints.dst_addr.text {
            if srv_name.len < 256 {
                srv_name.push(b);
            }
        }
    }
    if srv_port.len == 0 {
        if endpoints.dst_addr.port > 0 {
            fcgi_write_u64_ascii(srv_port, endpoints.dst_addr.port);
        } else if request.tls {
            for b in "443" {
                srv_port.push(b);
            }
        } else {
            for b in "80" {
                srv_port.push(b);
            }
        }
    }
}

fn fcgi_emit_server_and_peer_params(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    request: Request,
    endpoints: ForwardingEndpoints,
    env: RequestEnvView,
    effective_host: const u8[:]
) -> FcgiError {
    var srv_name: u8[..256] = [];
    var srv_port: u8[..32] = [];
    fcgi_resolve_server_host_port(request, endpoints, effective_host, srv_name, srv_port);
    var err = fcgi_emit_param(
        buf,
        env,
        "SERVER_NAME",
        srv_name[0..srv_name.len]
    );
    if err != FcgiError.None {
        return err;
    }
    err = fcgi_emit_param(
        buf,
        env,
        "SERVER_PORT",
        srv_port[0..srv_port.len]
    );
    if err != FcgiError.None {
        return err;
    }
    err = fcgi_emit_param(
        buf,
        env,
        "SERVER_ADDR",
        endpoints.dst_addr.text[0..endpoints.dst_addr.text.len]
    );
    if err != FcgiError.None {
        return err;
    }
    err = fcgi_emit_param(
        buf,
        env,
        "REMOTE_ADDR",
        endpoints.client_addr.text[0..endpoints.client_addr.text.len]
    );
    if err != FcgiError.None {
        return err;
    }
    var remote_port: u8[..32] = [];
    fcgi_write_u64_ascii(remote_port, endpoints.client_addr.port);
    err = fcgi_emit_param(
        buf,
        env,
        "REMOTE_PORT",
        remote_port[0..remote_port.len]
    );
    if err != FcgiError.None {
        return err;
    }
    if request.tls {
        return fcgi_emit_param(buf, env, "HTTPS", "on");
    }
    return FcgiError.None;
}

fn fcgi_emit_content_params(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    request: Request,
    env: RequestEnvView
) -> FcgiError {
    let cl_hdr = fcgi_find_header_ci(request, "content-length");
    if cl_hdr.present {
        let err = fcgi_emit_param(buf, env, "CONTENT_LENGTH", cl_hdr.value);
        if err != FcgiError.None {
            return err;
        }
    } else {
        match request.body_state {
            Buffered body => {
                if body.bytes.len > 0 {
                    var cl_buf: u8[..32] = [];
                    fcgi_write_u64_ascii(cl_buf, body.bytes.len);
                    let err = fcgi_emit_param(
                        buf,
                        env,
                        "CONTENT_LENGTH",
                        cl_buf[0..cl_buf.len]
                    );
                    if err != FcgiError.None {
                        return err;
                    }
                }
            },
            Streamed => {
            },
            Failed _ => {
            },
        }
    }
    let ct_hdr = fcgi_find_header_ci(request, "content-type");
    if ct_hdr.present {
        return fcgi_emit_param(buf, env, "CONTENT_TYPE", ct_hdr.value);
    }
    return FcgiError.None;
}

fn fcgi_emit_script_and_proto_params(
    buf: u8[..FCGI_PARAMS_BUF_MAX]&,
    request: Request,
    cfg: FcgiParamsConfig,
    env: RequestEnvView
) -> FcgiError {
    var err = fcgi_emit_param(buf, env, "SCRIPT_NAME", cfg.script_name);
    if err != FcgiError.None {
        return err;
    }
    err = fcgi_emit_param(buf, env, "PATH_INFO", cfg.path_info);
    if err != FcgiError.None {
        return err;
    }
    if cfg.script_filename.len > 0 {
        err = fcgi_emit_param(buf, env, "SCRIPT_FILENAME", cfg.script_filename);
        if err != FcgiError.None {
            return err;
        }
    }
    if cfg.document_root.len > 0 {
        err = fcgi_emit_param(buf, env, "DOCUMENT_ROOT", cfg.document_root);
        if err != FcgiError.None {
            return err;
        }
    }
    err = fcgi_emit_param(
        buf,
        env,
        "SERVER_PROTOCOL",
        fcgi_server_protocol(request.http_version)
    );
    if err != FcgiError.None {
        return err;
    }
    err = fcgi_emit_param(buf, env, "GATEWAY_INTERFACE", "CGI/1.1");
    if err != FcgiError.None {
        return err;
    }
    return fcgi_emit_param(buf, env, "SERVER_SOFTWARE", cfg.server_software);
}

fn fcgi_build_params(buf: u8[..FCGI_PARAMS_BUF_MAX]&, request: Request, endpoints: ForwardingEndpoints,
    cfg: FcgiParamsConfig, env: RequestEnvView) -> FcgiError {
        buf.clear();
        if fcgi_emit_content_params(buf, request, env) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        if fcgi_emit_param(buf, env, "REQUEST_METHOD", request.method) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        let effective_host = if cfg.send_delegated_uri {
            cfg.delegated_host
        } else {
            cfg.orig_host
        };
        let req_uri = if cfg.send_delegated_uri || cfg.orig_target.len == 0 {
            request.target
        } else {
            cfg.orig_target
        };
        if fcgi_emit_param(buf, env, "REQUEST_URI", req_uri) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        if fcgi_emit_param(buf, env, "QUERY_STRING", fcgi_query_string(request.target)) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        if fcgi_emit_script_and_proto_params(buf, request, cfg, env) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        if fcgi_emit_server_and_peer_params(buf, request, endpoints, env, effective_host) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        if cfg.remote_user.len > 0 && fcgi_emit_param(buf, env, "REMOTE_USER", cfg.remote_user) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        if cfg.auth_type.len > 0 && fcgi_emit_param(buf, env, "AUTH_TYPE", cfg.auth_type) != FcgiError.None {
            return FcgiError.ParamsLimit;
        }
        var err = fcgi_emit_http_headers(buf, request, env, effective_host);
        if err != FcgiError.None {
            return err;
        }
        for cmd in env.commands {
            let entry = request_env_entry_from(env.bytes, cmd);
            if !fcgi_write_nvp(buf, entry.name, entry.value) {
                return FcgiError.ParamsLimit;
            }
        }
        return FcgiError.None;
    }
