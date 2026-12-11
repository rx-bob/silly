namespace silly_client;

import silly from "../..";

import std;

import .backend_pool;
import .header_forwarding;
import .proxy_protocol_v1;
import .proxy_step;
import .proxy_target;
import .proxy_types;
import .request;
import .transport;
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
        var state = ProxyTransfer {
            tag: options.tag,
            poll_interval_ms: options.poll_interval_ms,
            inspection_bytes_max: options.inspection_bytes_max,
            capture_timing: silly::server_timing_enabled(ctx),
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
        return state, true;
    }

fn proxy_response<A>(ctx: silly::Context<A, ProxyTransfer> & , options: ProxyOptions) -> silly::ResponseError {
    if options.inspection_bytes_max < 0 || options.inspection_bytes_max > 32768
        || options.poll_interval_ms < 1 || options.poll_interval_ms > 1000
        || options.pending_bytes_max < 1 || options.pending_bytes_max > 4096
        || options.keepalive_timeout_ms < 0 || options.keepalive_timeout_ms > PROXY_KEEPALIVE_MAX_MS {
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
        let admitted = proxy_destination(client, request, options, outgoing, state.capture_timing);
        if admitted.ok {
            state.upstream = admitted.request;
        }
        return admitted.error;
    }

fn proxy_destination(client: Client, request: silly::Request, options: ProxyOptions,
    outgoing: RequestOptions, capture_timing: bool) -> ClientSubmitResult {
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
            return submit_proxy_request(client, request.target[start..], outgoing, capture_timing,
                options.keepalive_timeout_ms, pool.id);
        }
        if options.target_url.len == 0 {
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        return submit_proxy_request(client, options.target_url, outgoing, capture_timing,
            options.keepalive_timeout_ms);
    }
