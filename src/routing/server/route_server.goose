namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_substitute;
import src.routing.redirect.redirect_types;
import src.routing.router.router;
import src.routing.server.route_policy;
import src.routing.server.route_state_server;
import src.routing.types.route_captures;
import src.routing.types.route_match;
import src.routing.types.route_plan;
import src.routing.types.route_types;
import src.server.connection.server_errors;
import src.server.core.server_access_log;

fn serve<R, D, H>(options: ServerOptions) -> ServerResult {
    return serve_with_errors<R>(options, D, H, default_response_error);
}

fn serve_with_errors<R, D, H, E>(options: ServerOptions) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    let result = serve_resolved_with_errors<R>(resolved, D, H, E);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn serve_resolved_with_errors<R, D, H, E>(options: ServerOptions) -> ServerResult {
    if options.error_log_system_error != 0 || !valid_server_options(options) {
        return startup_server_options_failure(options);
    }
    var entries: RouteEntry<R>[>..] = [];
    var segments: RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = Router<R> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: options.route_limits,
        ..
    };
    D(router);
    var plan = prepare(router);
    if options.tunnel.enabled {
        plan.status_modules |= ROUTE_ALLOW_CONNECT_BIT;
    }
    if plan.issue.error != RouteError.None {
        return route_failure(plan.issue);
    }
    return serve_prepared_with_errors(options, plan, H, E);
}

fn route_failure(issue: RouteIssue) -> ServerResult {
    return ServerResult {
        ok: false,
        error: ServerError.Routes,
        stage: ServerStage.Startup,
        message: "invalid route declarations; see route_issue",
        route_issue: issue,
        ..
    };
}

fn serve_prepared<R, H>(options: ServerOptions, plan: RoutePlan<R>) -> ServerResult {
    return serve_prepared_with_errors(options, plan, H, default_response_error);
}

fn serve_prepared_with_errors<R, H, E>(options: ServerOptions, plan: RoutePlan<R>) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    var app = NoState {
    };
    let result = serve_prepared_with_cleanup_and_errors(resolved, plan, app, H, endpoint_cleanup, E);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn run_prepared_server<R, H>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, plan: RoutePlan<R>) -> ServerResult {
        return run_prepared_server_with_errors(options, listener, wake, plan, H, default_response_error);
    }

fn run_prepared_server_with_errors<R, H, E>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, plan: RoutePlan<R>) -> ServerResult {
        var app = NoState {
        };
        return run_prepared_server_with_cleanup_and_errors(options, listener, wake, plan, app,
            H, endpoint_cleanup, E);
    }

fn dispatch_route<R, A, S, H>(plan: RoutePlan<R>&, ctx: Context<A, S> & ) {
    dispatch_route_with_cleanup(plan, ctx, H, endpoint_cleanup);
}

fn resolve_dispatched_match<R, A, S>(plan: RoutePlan<R>&, ctx: Context<A, S> & ) -> RouteMatch {
    if ctx.request.route_id >= 0 && ctx.request.route_id < plan.entries.len
        && plan.issue.error == RouteError.None {
            return RouteMatch {
                result: RouteMatchResult.Matched,
                route_id: ctx.request.route_id,
                scope: plan.entries[ctx.request.route_id].scope,
                raw_suffix_start: ctx.request.raw_suffix_start,
            };
    }
    let audit = ctx.audit;
    if ctx.request.host_selection.status != HostSelectStatus.Unmatched
        && ctx.request.host_selection.scope >= 0 {
            if audit && audit.selection == CompletionSelection.Generated {
                return RouteMatch {
                    result: if ctx.request.method == "OPTIONS" {
                        RouteMatchResult.GeneratedOptions
                    } else {
                        RouteMatchResult.MethodNotAllowed
                    },
                    route_id: -1,
                    scope: ctx.request.host_selection.scope,
                };
            }
            if audit && audit.selection == CompletionSelection.NotFound {
                return RouteMatch {
                    result: RouteMatchResult.NotFound,
                    route_id: -1,
                    scope: ctx.request.host_selection.scope,
                };
            }
            if audit {
                return RouteMatch {
                    result: RouteMatchResult.InvalidMethod,
                    route_id: -1,
                    scope: ctx.request.host_selection.scope,
                };
            }
            return match_scoped_route(plan, ctx.request.host_selection.scope,
                ctx.request.method, ctx.request.target);
    }

    let host = HostContext {
        listener_id: ctx.request.listener_id,
        authority: request_authority(ctx.request.target, ctx.request.headers),
    };
    return match_host_route(plan, host, ctx.request.method, ctx.request.target);
}

fn reset_reprocessed_response(response: Response&) {
    response.trailer_count = 0;
    response.phase = ResponsePhase.Empty;
    response.error = ResponseError.None;
    response.status = 0;
}

fn dispatch_route_once<R, A, S, H, C>(plan: RoutePlan<R>&, ctx: Context<A, S> & ) {
    let selected = resolve_dispatched_match(plan, ctx);
    let audit = ctx.audit;
    if audit {
        audit.route_id = selected.route_id;
        audit.prefix_action_id = -1;
        audit.selection = if selected.result == RouteMatchResult.Matched {
            CompletionSelection.Matched
        } else if selected.result == RouteMatchResult.NotFound {
            CompletionSelection.NotFound
        } else if selected.result == RouteMatchResult.GeneratedOptions
            || selected.result == RouteMatchResult.MethodNotAllowed {
                CompletionSelection.Generated
        } else {
            CompletionSelection.Unavailable
        };
    }
    if selected.result == RouteMatchResult.Matched {
        dispatch_matched_route(plan, ctx, selected, H, C);
    } else if selected.result == RouteMatchResult.GeneratedOptions
        || selected.result == RouteMatchResult.MethodNotAllowed {
            route_method_reply(plan, ctx, selected);
    } else if selected.result == RouteMatchResult.NotFound {
        route_empty_reply(ctx, 404);
    } else if selected.result == RouteMatchResult.PathLimit {
        route_empty_reply(ctx, 414);
    } else {
        route_empty_reply(ctx, 400);
    }
}

fn dispatch_route_with_slot<R, A, S, H, C>(plan: RoutePlan<R>&, ctx: Context<A, S> & ,
    slot: InternalRedirectSlot&) {
        let offer = ctx.informational_output;
        if !offer {
            dispatch_route_once(plan, ctx, H, C);
            return;
        }
        var local_offer = InformationalOffer {
            state: offer.state,
            bytes: offer.bytes,
            configured_fields: offer.configured_fields,
            configured_bytes: offer.configured_bytes,
            rewrite_early: offer.rewrite_early,
            access_env: offer.access_env,
            informational_active: offer.informational_active,
            request_env: offer.request_env,
            redirect_slot: slot,
        };
        var local_ctx = ctx;
        local_ctx.informational_output .= local_offer;
        dispatch_route_once(plan, local_ctx, H, C);
    }

fn dispatch_route_with_cleanup<R, A, S, H, C>(plan: RoutePlan<R>&, ctx: Context<A, S> & ) {
    if !ctx.informational_output || !plan_redirects_enabled(plan) {
        dispatch_route_once(plan, ctx, H, C);
        return;
    }
    var slot = InternalRedirectSlot {
    };
    dispatch_route_with_slot(plan, ctx, slot, H, C);
    if !slot.active {
        return;
    }
    var hops: i64 = 0;
    let budget = plan_max_reprocesses(plan);
    while slot.active {
        slot.active = false;
        reset_reprocessed_response(ctx.response);
        if hops >= budget {
            route_empty_reply(ctx, 502);
            break;
        }
        hops += 1;
        var resolved = RedirectResolved {
        };
        let next_method = redirect_effective_method(slot.status, ctx.request.method);
        let auth = request_authority(ctx.request.target, ctx.request.headers);
        resolve_redirect_chain(plan, RedirectChainInput {
            method: next_method,
            target: slot.target_buf[..slot.target_len],
            host: HostContext {
                listener_id: ctx.request.listener_id,
                authority: auth,
                port: if ctx.request.tls {
                    443
                } else {
                    80
                },
            },
            is_tls: ctx.request.tls,
            starting_hops: hops,
        }, resolved);
        if resolved.status == RedirectStatus.LimitExceeded || resolved.status == RedirectStatus.InvalidTarget {
            route_empty_reply(ctx, 502);
            break;
        }
        if resolved.status == RedirectStatus.PathLimit {
            route_empty_reply(ctx, 414);
            break;
        }
        slot.reprocessed = true;
        slot.hops = resolved.hops;
        var next_req = ctx.request;
        next_req.method = resolved.method_buf[..resolved.method_len];
        next_req.target = resolved.target_buf[..resolved.target_len];
        next_req.host_selection = resolved.host_selection;
        next_req.route_id = resolved.route_id;
        next_req.raw_suffix_start = resolved.raw_suffix_start;
        var next_ctx = ctx;
        next_ctx.request .= next_req;
        dispatch_route_with_slot(plan, next_ctx, slot, H, C);
        hops = resolved.hops;
    }
}

fn bind_matched_offer<R>(plan: RoutePlan<R>&, entry: RouteEntry<R>, selected: RouteMatch,
    offer: InformationalOffer?) -> RequestEnvView {
        let env_leaf = header_rewrite_leaf(plan, entry.scope, selected.route_id,
            route_path(plan, selected.route_id));
        let env_view = request_env_view(plan, env_leaf);
        if offer {
            offer.request_env = env_view;
            if entry.early_count > 0 {
                offer.state.configured_start = entry.early_start;
                offer.state.configured_count = entry.early_count;
                offer.configured_fields = plan.early_fields;
                offer.configured_bytes = plan.bytes;
            }
        }
        return env_view;
    }

fn maybe_publish_automatic_early<R, A, S>(entry: RouteEntry<R>, offer: InformationalOffer?,
    routed: Context<A, S> & ) {
        let pending = routed.stream_start;
        if offer && (entry.early_count > 0 || offer.rewrite_early.commands.len > 0)
            && !offer.state.automatic_early_attempted && pending && pending.selected && pending.defer_headers
            && routed.response.phase == ResponsePhase.Prepared && routed.response.mode == ResponseBodyMode.Stream {
                offer.state.automatic_early_attempted = true;
                check_informational_eligibility(offer.state, routed.request);
                publish_informational(offer, 103, EMPTY_INFORMATIONAL_VIEWS, routed.response.limits.header_count_max);
        }
    }

fn matched_upstream_headers<R>(plan: RoutePlan<R>&, entry: RouteEntry<R>,
    selected: RouteMatch) -> HeaderRewriteProgram {
        if plan.upstream_rewrite_selections.len == 0 {
            return HeaderRewriteProgram {
            };
        }
        let leaf = if entry.is_prefix {
            header_rewrite_leaf(plan, entry.scope, -1, "")
        } else {
            header_rewrite_leaf(plan, entry.scope, selected.route_id, route_path(plan, selected.route_id))
        };
        return upstream_header_rewrite_program(plan, leaf);
    }

fn dispatch_external_redirect<R, A, S>(plan: RoutePlan<R>&, entry: RouteEntry<R>,
    selected: RouteMatch, routed: Context<A, S> & ) {
        let dest_url = plan.bytes[entry.redirect_url_start..entry.redirect_url_start + entry.redirect_url_bytes];
        let auth = request_authority(routed.request.target, routed.request.headers);
        var loc_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX];
        let loc_len = substitute_redirect_target(plan, RedirectSubInput {
            dest_url: dest_url,
            parsed_dest: parse_redirect_url(dest_url),
            raw_target: routed.request.target,
            raw_suffix_start: selected.raw_suffix_start,
            authority: auth,
            host_selection: routed.request.host_selection,
        }, loc_buf);
        if loc_len > 0 {
            let status = entry_redirect_status(entry.redirect_flags);
            if begin_response(routed.response, status) == ResponseError.None
                && add_header(routed.response, "Location", loc_buf[..loc_len]) == ResponseError.None {
                    prepare_response(routed.response);
            }
        } else {
            route_empty_reply(routed, 502);
        }
    }

fn dispatch_matched_route<R, A, S, H, C>(plan: RoutePlan<R>&, ctx: Context<A, S> & , selected: RouteMatch) {
    let entry = plan.entries[selected.route_id];
    let offer = ctx.informational_output;
    let env_view = bind_matched_offer(plan, entry, selected, offer);
    var fallback_state = InformationalOutput {
    };
    var fallback_offer = InformationalOffer {
        state: fallback_state,
        bytes: EMPTY_INFORMATIONAL_STORAGE,
        informational_active: false,
        request_env: env_view,
    };
    var routed = Context<A, S> {
        status_source: if entry.status_view == StatusView.None {
            null
        } else {
            ctx.status_source
        },
        status_view: entry.status_view,
        status_modules: entry.status_modules,
        status_path: if entry.status_view == StatusView.None {
            ""
        } else {
            route_path(plan, selected.route_id)
        },
        request: ctx.request,
        response: ctx.response,
        app: ctx.app,
        informational_output: if offer {
            ctx.informational_output
        } else if env_view.commands.len > 0 {
            fallback_offer
        } else {
            null
        },
        stream_start: ctx.stream_start,
        audit: ctx.audit,
        logger: ctx.logger,
        route_captures: if entry.is_prefix {
            RouteCaptures {
            }
        } else {
            route_captures(plan, selected.route_id, ctx.request.target)
        },
        prefix_attempt: entry.is_prefix,
        prefix_suffix_start: selected.raw_suffix_start,
        mount_prefix: if entry.is_prefix {
            route_path(plan, selected.route_id)
        } else {
            ""
        },
        endpoint_cache: ctx.endpoint_cache,
        upstream_headers: matched_upstream_headers(plan, entry, selected),
        ..
    };
    if entry_is_redirect(entry.redirect_flags) && !entry_redirect_internal(entry.redirect_flags) {
        dispatch_external_redirect(plan, entry, selected, routed);
    } else if entry.is_prefix {
        dispatch_prefix_actions(plan, routed, entry, H, C);
    } else {
        coordinate_endpoint(routed, entry.action, H, C);
    }
    maybe_publish_automatic_early(entry, offer, routed);
}

fn route_method_reply<R, A, S>(plan: RoutePlan<R>, ctx: Context<A, S> & , selected: RouteMatch) {
    var allow: u8[>..] = [];
    let allow_target = if ctx.request.method == "CONNECT" {
        "/"
    } else {
        ctx.request.target
    };
    let error = route_allow_scoped(allow, plan, selected.scope, allow_target,
        ctx.response.limits.header_bytes_max);
    if error != ResponseError.None {
        fail_response(ctx.response, error);
        return;
    }
    let status: i32 = if selected.result == RouteMatchResult.GeneratedOptions {
        204
    } else {
        405
    };
    if begin_response(ctx.response, status) != ResponseError.None {
        return;
    }
    if add_header(ctx.response, "Allow", allow) != ResponseError.None {
        return;
    }
    prepare_response(ctx.response);
}

fn route_empty_reply<A, S>(ctx: Context<A, S> & , status: i32) {
    if begin_response(ctx.response, status) == ResponseError.None {
        prepare_response(ctx.response);
    }
}

fn dispatch_prefix_actions<R, A, S, H, C>(plan: RoutePlan<R>&, ctx: Context<A, S> & ,
    entry: RouteEntry<R>) {
        let audit = ctx.audit;
        let pending = ctx.stream_start;
        var first = entry.prefix_action_start;
        let end = entry.prefix_action_start + entry.prefix_action_count;
        if pending && pending.prefix_resume {
            first = pending.prefix_action;
            if first < entry.prefix_action_start || first >= end {
                close_file(pending.prefix_file);
                pending.prefix_pending = false;
                pending.prefix_resume = false;
                pending.state = default<S>();
                fail_response(ctx.response, ResponseError.InvalidState);
                C(ctx.app, handler_outcome(ctx.response, RouteSelection.Matched));
                return;
            }
            if audit {
                audit.prefix_action_id = first;
            }
            pending.prefix_resume = false;
            pending.prefix_pending = false;
            let disposition = complete_prefix_file(ctx);
            if disposition == AttemptDisposition.Pending {
                pending.prefix_action = first;
                return;
            }
            if pending.prefix_index.resolved {
                ctx.attempt_disposition = AttemptDisposition.Final;
                endpoint(ctx, plan.prefix_actions[first], H);
                C(ctx.app, handler_outcome(ctx.response, RouteSelection.Matched));
                return;
            }
            if disposition != AttemptDisposition.Declined {
                C(ctx.app, handler_outcome(ctx.response, RouteSelection.Matched));
                return;
            }
            first += 1;
        }
        for action_id in first..end {
            if audit {
                audit.prefix_action_id = action_id;
                audit.handler_ran = true;
            }
            ctx.attempt_disposition = AttemptDisposition.Final;
            endpoint(ctx, plan.prefix_actions[action_id], H);
            if ctx.attempt_disposition == AttemptDisposition.Pending && pending {
                pending.prefix_action = action_id;
                return;
            }
            if ctx.attempt_disposition != AttemptDisposition.Declined {
                C(ctx.app, handler_outcome(ctx.response, RouteSelection.Matched));
                return;
            }
        }
        if audit {
            audit.selection = CompletionSelection.NotFound;
            audit.prefix_action_id = -1;
        }
        route_empty_reply(ctx, 404);
        C(ctx.app, handler_outcome(ctx.response, RouteSelection.NotFound));
    }
