namespace silly_client;

import silly from "../..";

import std;

import .backend_pool;
import .expect_policy;
import .header_forwarding;
import .http2_policy;
import .http3_policy;
import .location_rewrite;
import .proxy_protocol_v1;
import .proxy_step;
import .proxy_target;
import .proxy_types;
import .request;
import .transport;
import .tunnel.handshake;
import .tunnel.tunnel;
import .types;
import silly;

fn prepare_proxy_transfer<A>(ctx: silly::Context<A, ProxyTransfer> & , options: ProxyOptions,
    capture_informational: bool, endpoints: silly::ForwardingEndpoints) -> ProxyTransfer, bool {
        var forwarded = forward_request_headers(ctx.request, options.headers, ForwardPolicy {
            authorization: options.authorization,
            authorization_value: options.authorization_value,
            host: options.host,
            host_value: options.host_value,
            decoding: options.decoding,
            emit_via_header: options.emit_via_header,
            emit_x_forwarded_headers: options.emit_x_forwarded_headers,
            preserve_x_forwarded_proto: options.preserve_x_forwarded_proto,
            client_addr: endpoints.client_addr,
            route_header_rules: ctx.upstream_headers,
            header_rules: options.header_rules,
        });
        let telemetry_mask = silly::access_telemetry_mask(ctx);
        let capture_timing = silly::server_timing_enabled(ctx)
            || (telemetry_mask & silly::ACCESS_CAP_PROXY_TIMING) != 0;
        let capture_proxy_bytes = (telemetry_mask & silly::ACCESS_CAP_PROXY_BYTES) != 0;
        let capture_proxy_tls = (telemetry_mask & silly::ACCESS_CAP_PROXY_TLS) != 0;
        var state = ProxyTransfer {
            tag: options.tag,
            poll_interval_ms: options.poll_interval_ms,
            inspection_bytes_max: options.inspection_bytes_max,
            capture_timing: capture_timing,
            capture_proxy_bytes: capture_proxy_bytes,
            capture_proxy_tls: capture_proxy_tls,
            forward_close_connection: options.forward_close_connection,
            ..
        };
        if ctx.request.method.len > state.method.cap {
            return state, false;
        }
        state.method.append(ctx.request.method);
        if forwarded.error != ClientError.None {
            state.failure.error = forwarded.error;
            return state, true;
        }
        var fields: RequestHeader[..128] = [];
        for index in forwarded.fields.len {
            fields.push(forward_header(forwarded, index));
        }
        var client = options.client;
        client.proxy_owned = true;
        let logger = ctx.logger;
        if logger {
            client.logger = logger;
            client.has_logger = true;
        }
        state.failure.error = admit_proxy_request(state, ctx.request, options, client, fields,
            ProxyAdmissionMeta {
                capture_informational: capture_informational,
                endpoints: endpoints,
            });
        if state.failure.error == ClientError.None {
            populate_location_rewrite(state, ctx, options);
        }
        return state, true;
    }

fn resolve_public_scheme(request: const silly::Request&, override_scheme: const u8[:]) -> const u8[:] {
    if override_scheme.len > 0 {
        return override_scheme;
    }
    if request.target.len >= 8 && lr_ascii_equal_ci(request.target[..8], "https://") {
        return "https";
    }
    if request.target.len >= 7 && lr_ascii_equal_ci(request.target[..7], "http://") {
        return "http";
    }
    return if request.tls {
        "https"
    } else {
        "http"
    };
}

fn populate_location_rewrite<A>(state: ProxyTransfer&, ctx: silly::Context<A, ProxyTransfer> & ,
    options: ProxyOptions) {
        state.location_mode = options.location_rewrite.mode;
        if options.location_rewrite.mode == LocationRewriteMode.Disabled {
            return;
        }
        state.location_host_mode = options.host;
        state.location_has_pool = if options.pool {
            true
        } else {
            false
        };
        let pub_auth = if options.location_rewrite.public_authority.len > 0 {
            options.location_rewrite.public_authority
        } else {
            silly::request_authority(ctx.request.target, ctx.request.headers)
        };
        if pub_auth.len == 0 {
            return;
        }
        let pub_scheme = resolve_public_scheme(ctx.request, options.location_rewrite.public_scheme);
        let mount = if options.location_rewrite.mount_prefix.len > 0 {
            options.location_rewrite.mount_prefix
        } else {
            ctx.mount_prefix
        };
        let incoming = if options.host == ProxyHost.Override {
            options.host_value
        } else if options.host == ProxyHost.Incoming {
            silly::request_authority(ctx.request.target, ctx.request.headers)
        } else {
            ""
        };
        let upstream = if state.location_has_pool {
            ""
        } else if options.location_rewrite.upstream_url.len > 0 {
            options.location_rewrite.upstream_url
        } else {
            options.target_url
        };
        let total = pub_scheme.len + pub_auth.len + mount.len + incoming.len + upstream.len;
        if total > state.location_bytes.cap {
            state.failure.error = ClientError.Limit;
            return;
        }
        state.location_bytes.append(pub_scheme);
        state.location_public_scheme_end = state.location_bytes.len;
        state.location_bytes.append(pub_auth);
        state.location_public_auth_end = state.location_bytes.len;
        state.location_bytes.append(mount);
        state.location_mount_end = state.location_bytes.len;
        state.location_bytes.append(incoming);
        state.location_incoming_end = state.location_bytes.len;
        state.location_bytes.append(upstream);
        state.location_upstream_end = state.location_bytes.len;
    }

fn proxy_response<A>(ctx: silly::Context<A, ProxyTransfer> & , options: ProxyOptions) -> silly::ResponseError {
    if options.tunnel == TunnelPolicy.On && is_tunnel_request(ctx.request) {
        return proxy_tunnel(ctx, options);
    }
    if options.inspection_bytes_max < 0 || options.inspection_bytes_max > 32768
        || options.poll_interval_ms < 1 || options.poll_interval_ms > 1000
        || options.pending_bytes_max < 1 || options.pending_bytes_max > 4096
        || options.keepalive_timeout_ms < 0 || options.keepalive_timeout_ms > PROXY_KEEPALIVE_MAX_MS {
            return silly::ResponseError.InvalidLimits;
    }
    let resolved_tls = resolve_override_tls_options(options.tls);
    if !resolved_tls.ok {
        return silly::ResponseError.InvalidLimits;
    }
    let resolved_http2 = resolve_override_http2_options(options.http2);
    if !resolved_http2.ok {
        return silly::ResponseError.InvalidLimits;
    }
    let resolved_http3 = resolve_override_http3_options(options.http3);
    if !resolved_http3.ok {
        return silly::ResponseError.InvalidLimits;
    }
    if !valid_expect_timeout(options.expect_timeout_ms, true) {
        return silly::ResponseError.InvalidLimits;
    }
    let sink = ctx.stream_start;
    guard sink else {
        return silly::ResponseError.InvalidState;
    }
    if sink.selected {
        return silly::ResponseError.AlreadyStarted;
    }
    let endpoints = silly::resolve_forwarding_endpoints(ctx,
        options.emit_x_forwarded_headers || options.proxy_protocol, options.proxy_protocol);
    var state, ok = prepare_proxy_transfer(ctx, options, silly::informational_enabled(ctx), endpoints);
    if !ok {
        return silly::ResponseError.InvalidHeader;
    }
    let result = silly::start_stream(ctx, 200, state);
    if result != silly::ResponseError.None {
        abandon(state.upstream);
        return result;
    }
    sink.input = state.input_enabled;
    sink.defer_headers = true;
    sink.duplex = true;
    sink.pending_bytes_max = options.pending_bytes_max;
    return silly::ResponseError.None;
}

struct ProxyAdmissionMeta {
    capture_informational: bool = false,
    endpoints: silly::ForwardingEndpoints = silly::ForwardingEndpoints {
    },
}

fn admit_proxy_request(state: ProxyTransfer&, request: silly::Request,
    options: ProxyOptions, client: Client, fields: RequestHeader[:],
    meta: ProxyAdmissionMeta = ProxyAdmissionMeta {
    }) -> ClientError {
        let proxy_header: u8[..112] = if options.proxy_protocol {
            format_proxy_v1_header(meta.endpoints.client_addr, meta.endpoints.dst_addr)
        } else {
            []
        };
        var outgoing = RequestOptions {
            method: request.method,
            headers: fields,
            decoding: options.decoding,
            suppress_default_accept: options.suppress_default_accept,
            correlation: options.correlation,
            capture_informational: meta.capture_informational,
            proxy_protocol: options.proxy_protocol,
            proxy_header: proxy_header,
            tls: options.tls,
            http2: options.http2,
            expect: options.expect,
            expect_timeout_ms: options.expect_timeout_ms,
            http3: options.http3,
            ..
        };
        match request.body_state {
            Buffered body => {
                if body.bytes.len > 0 {
                    outgoing.body_mode = ClientBodyMode.Buffered;
                    outgoing.body = body.bytes;
                }
            },
            Streamed => {
                if request.body_framing != silly::BodyFraming.None
                    && !(request.body_framing == silly::BodyFraming.Fixed
                    && silly::header(request, "Content-Length").value == "0") {
                        outgoing.body_mode = ClientBodyMode.Stream;
                        state.input_enabled = true;
                        state.input_ended = false;
                        state.upload_finished = false;
                }
            },
            Failed _ => {
                return ClientError.Invalid;
            },
        }
        let eff_expect = if options.expect == UpstreamExpect.Inherit {
            client.expect_default
        } else {
            options.expect
        };
        let expect_on = expect_applicable(eff_expect, request.method, outgoing.body_mode,
            outgoing.body.len, outgoing.body_length);
        state.expect_active = expect_on;
        state.awaiting_continue = expect_on;
        let admitted = proxy_destination(client, request, options, outgoing, ProxyCaptureFlags {
            timing: state.capture_timing,
            bytes: state.capture_proxy_bytes,
            tls: state.capture_proxy_tls,
        });
        if admitted.ok {
            state.upstream = admitted.request;
        }
        return admitted.error;
    }

struct ProxyCaptureFlags {
    timing: bool = false,
    bytes: bool = false,
    tls: bool = false,
}

fn proxy_destination(client: Client, request: silly::Request, options: ProxyOptions,
    outgoing: RequestOptions, capture: ProxyCaptureFlags) -> ClientSubmitResult {
        let pool = options.pool;
        if pool {
            if options.target_url.len > 0 || pool.epoch != client.epoch || pool.id <= 0 {
                return ClientSubmitResult {
                    ok: false,
                    error: ClientError.Invalid,
                    ..
                };
            }
            var start = request.raw_suffix_start;
            if start < 0 {
                start = 0;
            }
            let query_start = find(request.target, "?");
            let path_end = if query_start < 0 {
                request.target.len
            } else {
                query_start
            };
            if request.target.len == 0 || request.target[0] != '/' || start > path_end {
                return ClientSubmitResult {
                    ok: false,
                    error: ClientError.Invalid,
                    ..
                };
            }
            return submit_request_hop(client, request.target[start..], outgoing, NativeSubmitOptions {
                hops: 0,
                capture_proxy_timing: capture.timing,
                keepalive_timeout_ms: options.keepalive_timeout_ms,
                pool: pool.id,
                capture_proxy_bytes: capture.bytes,
                capture_proxy_tls: capture.tls,
            });
        }
        if options.target_url.len == 0 {
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        return submit_request_hop(client, options.target_url, outgoing, NativeSubmitOptions {
            hops: 0,
            capture_proxy_timing: capture.timing,
            keepalive_timeout_ms: options.keepalive_timeout_ms,
            pool: 0,
            capture_proxy_bytes: capture.bytes,
            capture_proxy_tls: capture.tls,
        });
    }
