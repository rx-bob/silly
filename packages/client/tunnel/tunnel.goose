namespace silly_client;

import expect_policy;
import forward_tokens;
import http2_policy;
import http3_policy;
import proxy_types;
import request;
import tunnel.dial;
import tunnel.handshake;
import tunnel.lease;
import tunnel.types;
import types;

fn tunnel_relay_skip_header(name: const u8[:], is_h2_connect: bool, is_tunnel: bool) -> bool {
    if request_name_equal(name, "Content-Length") || request_name_equal(name, "Transfer-Encoding")
        || request_name_equal(name, "Keep-Alive") || request_name_equal(name, "Proxy-Connection")
        || request_name_equal(name, "TE") || request_name_equal(name, "Trailer")
        || request_name_equal(name, "Connection") || request_name_equal(name, "Upgrade") {
            return true;
    }
    if is_h2_connect && request_name_equal(name, "Sec-WebSocket-Accept") {
        return true;
    }
    return false;
}

fn tunnel_relay_headers(ctx_res: silly::Response&, hs: TunnelHandshakeResult&, is_h2_connect: bool,
    is_tunnel: bool) -> silly::ResponseError {
        for i in hs.fields.len {
            let view = silly::header_view(hs.fields, hs.header_bytes, i);
            if tunnel_relay_skip_header(view.name, is_h2_connect, is_tunnel) {
                continue;
            }
            let err = silly::add_header(ctx_res, view.name, view.value);
            if err != silly::ResponseError.None {
                return err;
            }
        }
        return silly::ResponseError.None;
    }

fn tunnel_finish_fallback<A>(ctx: silly::Context<A, ProxyTransfer> & ,
    dial: TunnelDialResult&, lease: TunnelLeaseState&,
    hs: TunnelHandshakeResult&) -> silly::ResponseError {
        tunnel_release_dial(dial);
        tunnel_pool_finish(lease, 1);
        let b_err = silly::begin_response(ctx.response, hs.status);
        if b_err != silly::ResponseError.None {
            return b_err;
        }
        let h_err = tunnel_relay_headers(ctx.response, hs, false, false);
        if h_err != silly::ResponseError.None {
            return h_err;
        }
        let body_err = silly::append_body(ctx.response, hs.body);
        if body_err != silly::ResponseError.None {
            return body_err;
        }
        return silly::prepare_response(ctx.response);
    }

fn tunnel_finish_accept<A>(ctx: silly::Context<A, ProxyTransfer> & ,
    dial: TunnelDialResult&, lease: TunnelLeaseState&,
    hs: TunnelHandshakeResult&) -> silly::ResponseError {
        let _ = tunnel_pool_grant(lease);
        tunnel_pool_finish(lease, 1);
        let is_connect = ctx.request.method == "CONNECT";
        let is_h2_connect = is_connect && ctx.request.http_version == silly::HttpVersion.Http2;
        let b_err = silly::begin_response(ctx.response, 200);
        if b_err != silly::ResponseError.None {
            tunnel_release_dial(dial);
            return b_err;
        }
        let h_err = tunnel_relay_headers(ctx.response, hs, is_h2_connect, true);
        if h_err != silly::ResponseError.None {
            tunnel_release_dial(dial);
            return h_err;
        }
        let tunnel_status: i32 = if is_connect {
            200
        } else {
            101
        };
        let acc_err = silly::accept_tunnel_with(ctx, dial.descriptor, silly::TunnelAcceptOptions {
            status: tunnel_status,
            tls_provider: dial.tls_provider,
            tls_context: dial.tls_context,
            tls_session: dial.tls_session,
            ..
        });
        if acc_err != silly::ResponseError.None {
            tunnel_release_dial(dial);
            return acc_err;
        }
        return silly::ResponseError.None;
    }

fn proxy_tunnel<A>(ctx: silly::Context<A, ProxyTransfer> & ,
    options: ProxyOptions) -> silly::ResponseError {
        if options.tunnel_io_timeout_ms < 1 || options.tunnel_io_timeout_ms > 2147483647
            || !resolve_override_tls_options(options.tls).ok
            || !resolve_override_http2_options(options.http2).ok
            || !resolve_override_http3_options(options.http3).ok
            || !valid_expect_timeout(options.expect_timeout_ms, true) {
                return silly::ResponseError.InvalidLimits;
        }
        let pending = ctx.response.tunnel_accept;
        guard pending else {
            return silly::ResponseError.InvalidState;
        }
        if pending.selected {
            return silly::ResponseError.AlreadyStarted;
        }
        let endpoints = silly::resolve_forwarding_endpoints(ctx,
            options.emit_x_forwarded_headers || options.proxy_protocol, options.proxy_protocol);
        var lease = TunnelLeaseState {
            ..
        };
        var dial = dial_tunnel_with_pool(options, endpoints, lease);
        if !dial.ok {
            tunnel_pool_finish(lease, 2);
            return silly::respond_text(ctx, if dial.error == ClientError.Timeout {
                504
            } else {
                502
            }, "");
        }
        var ws_key: u8[..32] = [];
        let req_bytes, fmt_err = format_upstream_handshake(ctx.request, options, dial.target,
            endpoints, ctx.upstream_headers, ws_key);
        if fmt_err != ClientError.None {
            tunnel_release_dial(dial);
            tunnel_pool_finish(lease, 2);
            return silly::respond_text(ctx, 502, "");
        }
        let is_ws = is_ws_tunnel_request(ctx.request);
        var hs = perform_upstream_handshake(dial, req_bytes, is_ws, ws_key, options.tunnel_io_timeout_ms);
        if !hs.ok {
            tunnel_release_dial(dial);
            tunnel_pool_finish(lease, 2);
            return silly::respond_text(ctx, if hs.error == ClientError.Timeout {
                504
            } else {
                502
            }, "");
        }
        if !hs.is_tunnel {
            return tunnel_finish_fallback(ctx, dial, lease, hs);
        }
        return tunnel_finish_accept(ctx, dial, lease, hs);
    }
