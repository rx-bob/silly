namespace silly;

import src.observability.access_log.telemetry;
import src.observability.status.options;
import src.observability.status.snapshot;
import src.server.proxy_protocol.address;
import src.server.proxy_protocol.types;

enum AttemptDisposition {
    Final,
    Declined,
    Pending,
}

struct Context<A, S> {
    status_source: StatusSource? = null,
    status_view: StatusView = StatusView.None,
    status_modules: i64 = 0,
    status_path: const u8[:] = "",
    request: const Request&,
    response: Response&,
    app: A&,
    informational_output: InformationalOffer? = null,
    stream_start: StreamStart<S>? = null,
    audit: CompletionData? = null,
    access_env: AccessEnvVars? = null,
    logger: const quill::Logger? = null,
    route_captures: RouteCaptures = RouteCaptures {
    },
    prefix_attempt: bool = false,
    attempt_disposition: AttemptDisposition = AttemptDisposition.Final,
    prefix_suffix_start: i64 = -1,
    mount_prefix: const u8[:] = "",
    endpoint_cache: EndpointCache? = null,
    upstream_headers: HeaderRewriteProgram = HeaderRewriteProgram {
    },
}

fn param<A, S>(ctx: Context<A, S> & , name: u8[:]) -> FieldValue {
    return param(ctx.route_captures, name);
}

fn client_addr<A, S>(ctx: Context<A, S> & ) -> PeerAddress {
    return ctx.request.client_addr;
}

fn actual_peer_addr<A, S>(ctx: Context<A, S> & ) -> PeerAddress {
    return ctx.request.actual_peer_addr;
}

fn client_ip<A, S>(ctx: Context<A, S> & ) -> const u8[:] {
    return ctx.request.client_addr.text;
}

fn actual_peer_ip<A, S>(ctx: Context<A, S> & ) -> const u8[:] {
    return ctx.request.actual_peer_addr.text;
}

fn resolve_forwarding_endpoints<A, S>(ctx: Context<A, S> & , need_peer: bool,
    need_local: bool) -> ForwardingEndpoints {
        let cache = ctx.endpoint_cache;
        if cache {
            if need_peer && !cache.peer_resolved && ctx.request.client_addr.origin == PeerOrigin.None
                && cache.socket.fd >= 0 {
                    let os_peer = capture_os_peer(cache.socket);
                    cache.actual_peer_addr = os_peer;
                    cache.client_addr = os_peer;
                    cache.peer_resolved = true;
            }
            if need_local && !cache.local_resolved && ctx.request.dst_addr.family == PeerFamily.Unspecified
                && cache.socket.fd >= 0 {
                    cache.dst_addr = capture_os_local(cache.socket);
                    cache.local_resolved = true;
            }
        }
        let client = if ctx.request.client_addr.origin != PeerOrigin.None {
            ctx.request.client_addr
        } else if cache && cache.peer_resolved {
            cache.client_addr
        } else {
            PeerAddress {
            }
        };
        let actual_peer = if ctx.request.actual_peer_addr.origin != PeerOrigin.None {
            ctx.request.actual_peer_addr
        } else if cache && cache.peer_resolved {
            cache.actual_peer_addr
        } else {
            PeerAddress {
            }
        };
        let dst = if ctx.request.dst_addr.family != PeerFamily.Unspecified {
            ctx.request.dst_addr
        } else if cache && cache.local_resolved {
            cache.dst_addr
        } else {
            PeerAddress {
            }
        };
        return ForwardingEndpoints {
            client_addr: client,
            actual_peer_addr: actual_peer,
            dst_addr: dst,
        };
    }

fn start_stream<A, S>(ctx: Context<A, S> & , status: i32, state: S) -> ResponseError {
    let pending = ctx.stream_start;
    guard pending else {
        return ResponseError.InvalidState;
    }
    if pending.selected {
        return ResponseError.AlreadyStarted;
    }
    let result = begin_response(ctx.response, status);
    if result != ResponseError.None {
        return result;
    }

    var owned: S = default<S>();
    owned = state;
    pending.state = owned;
    pending.selected = true;
    ctx.response.mode = ResponseBodyMode.Stream;
    return prepare_response(ctx.response);
}

enum RouteSelection {
    Matched,
    NotFound,
}

enum HandlerOutcome {
    Prepared,
    RouteNotFound,
    MissingResponse,
    Failed {
        error: ResponseError,
    },
}

fn header<A, S>(ctx: Context<A, S> & , name: u8[:]) -> FieldValue {
    return header(ctx.request, name);
}

fn header_raw<A, S>(ctx: Context<A, S> & , name: u8[:]) -> FieldValue {
    return header_raw(ctx.request, name);
}

fn header_wire<A, S>(ctx: Context<A, S> & , name: u8[:]) -> FieldValue {
    return header_wire(ctx.request, name);
}

fn header_values<A, S>(ctx: Context<A, S> & , name: u8[:],
    mode: HeaderValueMode = HeaderValueMode.Trimmed) -> HeaderValues {
        return header_values(ctx.request, name, mode);
    }

fn body_view<A, S>(ctx: Context<A, S> & ) -> BodyView {
    return body_view(ctx.request);
}

fn handler_outcome(response: Response, selection: RouteSelection) -> HandlerOutcome {
    if response.phase == ResponsePhase.Failed || response.phase == ResponsePhase.Cancelled {
        return HandlerOutcome.Failed {
            error: response.error,
        };
    }
    if response.phase == ResponsePhase.Prepared {
        return HandlerOutcome.Prepared;
    }
    if selection == RouteSelection.NotFound && response.phase == ResponsePhase.Empty {
        return HandlerOutcome.RouteNotFound;
    }
    if response.phase != ResponsePhase.Empty && response.phase != ResponsePhase.Preparing {
        return HandlerOutcome.Failed {
            error: ResponseError.InvalidState,
        };
    }
    return HandlerOutcome.MissingResponse;
}

fn convert_error<A, S, E, F>(ctx: Context<A, S> & , error: E) -> HandlerOutcome {
    if ctx.response.phase == ResponsePhase.Committed {
        cancel_response(ctx.response, ResponseError.Application);
        return HandlerOutcome.Failed {
            error: ResponseError.Application,
        };
    }
    if ctx.response.phase != ResponsePhase.Empty {
        return HandlerOutcome.Failed {
            error: ResponseError.AlreadyStarted,
        };
    }
    F(ctx, error);
    return handler_outcome(ctx.response, RouteSelection.Matched);
}

fn access_telemetry_mask<A, S>(ctx: Context<A, S> & ) -> i64 {
    return ctx.request.access_telemetry_mask;
}
