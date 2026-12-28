namespace silly;

import quill from "../../../vendors/quill";

import src.fastcgi.client.fastcgi_pool;
import src.fastcgi.client.fastcgi_types;
import src.fastcgi.wire.fastcgi_encode;
import src.fastcgi.wire.fastcgi_params;
import src.fastcgi.wire.fastcgi_wire_types;
import src.handlers.context;
import src.policy.request_env.request_env_view;
import src.response.response;
import src.transport.transport;

fn fcgi_valid_options(options: FastCgiOptions) -> bool {
    if options.io_timeout_ms < 1 || options.io_timeout_ms > 3600000 {
        return false;
    }
    if options.keepalive_timeout_ms < 0 || options.keepalive_timeout_ms > 3600000 {
        return false;
    }
    if options.poll_interval_ms < 1 || options.poll_interval_ms > 1000 {
        return false;
    }
    if options.pending_bytes_max < 1 || options.pending_bytes_max > 4096 {
        return false;
    }
    return true;
}

fn fastcgi_connect_fresh(state: FastCgiTransfer&, now: i64) -> bool {
    let opened = if state.endpoint.kind == FcgiEndpointKind.Unix {
        silly_transport::connect_unix(state.endpoint.unix_path[..])
    } else {
        silly_transport::connect(state.endpoint.resolved_addr[..], state.endpoint.port)
    };
    if opened.status == silly_transport::IoStatus.Ready {
        state.fd = opened.descriptor.fd;
        state.reused_conn = false;
        state.phase = FastCgiPhase.Streaming;
        state.last_activity_ms = now;
        return true;
    }
    if opened.status == silly_transport::IoStatus.WouldBlock {
        state.fd = opened.descriptor.fd;
        state.reused_conn = false;
        state.phase = FastCgiPhase.Connecting;
        state.last_activity_ms = now;
        return true;
    }
    return false;
}

fn fcgi_append_stdin_bytes(tx_buf: u8[..24576]&, req_id: u16, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        var chunk_len = data.len - off;
        if chunk_len > 8192 {
            chunk_len = 8192;
        }
        var tmp: u8[..FCGI_PARAMS_BUF_MAX] = [];
        if !fcgi_write_stdin_record(tmp, req_id, data[off..off + chunk_len]) {
            return false;
        }
        if tx_buf.len + tmp.len > 24576 {
            return false;
        }
        tx_buf.append(tmp[..]);
        off += chunk_len;
    }
    return true;
}

fn fcgi_append_stdin_eof(tx_buf: u8[..24576]&, req_id: u16) -> bool {
    var tmp: u8[..FCGI_PARAMS_BUF_MAX] = [];
    if !fcgi_write_empty_record(tmp, FCGI_STDIN, req_id) {
        return false;
    }
    if tx_buf.len + tmp.len > 24576 {
        return false;
    }
    tx_buf.append(tmp[..]);
    return true;
}

fn fcgi_encode_initial_tx<A>(
    ctx: Context<A, FastCgiTransfer> & ,
    state: FastCgiTransfer&,
    options: FastCgiOptions,
    endpoints: ForwardingEndpoints,
    env_view: RequestEnvView,
) -> bool {
    var tmp: u8[..FCGI_PARAMS_BUF_MAX] = [];
    let flags: u8 = if state.keep_conn_requested {
        FCGI_KEEP_CONN
    } else {
        0
    };
    if !fcgi_write_begin_request(tmp, state.request_id, FCGI_RESPONDER, flags) {
        return false;
    }
    state.tx_buf.append(tmp[..]);

    tmp.clear();
    var params_buf: u8[..FCGI_PARAMS_BUF_MAX] = [];
    let params_meta = FcgiParamsInput {
        script_name: options.script_name[..],
        path_info: options.path_info[..],
        script_filename: options.script_filename[..],
        document_root: options.document_root[..],
        server_software: options.server_software[..],
        remote_addr: endpoints.client_ip[..],
        remote_port: endpoints.client_port,
        server_addr: endpoints.local_ip[..],
        server_port: endpoints.local_port,
        https_enabled: endpoints.https,
        ..
    };
    if !fcgi_build_params(params_buf, ctx.request, env_view, params_meta) {
        return false;
    }
    if !fcgi_write_params_records(tmp, state.request_id, params_buf[..]) {
        return false;
    }
    if state.tx_buf.len + tmp.len > 24576 {
        return false;
    }
    state.tx_buf.append(tmp[..]);

    if ctx.request.body_state == RequestBody.Buffered {
        if ctx.request.body.len > 0 {
            if !fcgi_append_stdin_bytes(state.tx_buf, state.request_id, ctx.request.body) {
                return false;
            }
        }
        if !fcgi_append_stdin_eof(state.tx_buf, state.request_id) {
            return false;
        }
        state.stdin_eof_sent = true;
        state.input_ended = true;
    } else if ctx.request.body_state == RequestBody.None {
        if !fcgi_append_stdin_eof(state.tx_buf, state.request_id) {
            return false;
        }
        state.stdin_eof_sent = true;
        state.input_ended = true;
    } else if ctx.request.body_state == RequestBody.Failed {
        return false;
    }
    return true;
}

fn fastcgi_response<A>(
    ctx: Context<A, FastCgiTransfer> & ,
    options: FastCgiOptions,
    pool: FastCgiPool&,
) -> ResponseError {
    if !fcgi_valid_options(options) {
        return ResponseError.InvalidState;
    }
    let sink = ctx.stream_start;
    guard sink else {
        return ResponseError.InvalidState;
    }
    var endpoint = options.endpoint;
    if !fastcgi_resolve_endpoint(endpoint) {
        return ResponseError.InvalidState;
    }
    let endpoints = resolve_forwarding_endpoints(ctx, true, true);
    let env_view = request_env(ctx);
    var state = FastCgiTransfer {
        endpoint: endpoint,
        endpoint_id: options.endpoint_id,
        request_id: 1,
        io_timeout_ms: options.io_timeout_ms,
        keepalive_timeout_ms: options.keepalive_timeout_ms,
        poll_interval_ms: options.poll_interval_ms,
        pending_bytes_max: options.pending_bytes_max,
        keep_conn_requested: options.keepalive_timeout_ms > 0,
        logger: ctx.logger,
        is_head: ctx.request.method == "HEAD",
        ..
    };

    if !fcgi_encode_initial_tx(ctx, state, options, endpoints, env_view) {
        return ResponseError.InvalidState;
    }

    let now = silly_transport::monotonic_ms().count;
    state.start_ms = now;
    state.last_activity_ms = now;
    state.deadline_ms = now + options.io_timeout_ms;

    let pooled_fd = fastcgi_pool_acquire(pool, options.endpoint_id, now, options.keepalive_timeout_ms);
    if pooled_fd >= 0 {
        state.fd = pooled_fd;
        state.reused_conn = true;
        state.phase = FastCgiPhase.Streaming;
    } else {
        if !fastcgi_connect_fresh(state, now) {
            return ResponseError.Application;
        }
    }

    sink.input = ctx.request.body_state == RequestBody.Streamed;
    sink.duplex = true;
    sink.defer_headers = true;
    return start_stream(ctx, 200, state);
}

fn fastcgi_script_response<A>(
    ctx: Context<A, FastCgiTransfer> & ,
    options: FastCgiOptions,
    script: const u8[:],
    document_root: const u8[:],
    pool: FastCgiPool&,
) -> ResponseError {
    var eff = options;
    if script.len > 0 && script.len <= 512 {
        eff.script_filename.clear();
        eff.script_filename.append(script);
    }
    if document_root.len > 0 && document_root.len <= 512 {
        eff.document_root.clear();
        eff.document_root.append(document_root);
    }
    return fastcgi_response(ctx, eff, pool);
}
