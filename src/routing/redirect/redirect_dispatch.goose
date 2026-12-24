namespace silly;

import quill from "../../../vendors/quill";

import src.handlers.context;
import src.handlers.state;
import src.http.parser.http_head_types;
import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_substitute;
import src.routing.redirect.redirect_types;
import src.routing.server.route_driver;
import src.routing.server.route_lifecycle;
import src.routing.types.route_match;
import src.routing.types.route_types;
import src.server.core.server_diagnostics;
import src.server.core.server_options;
import src.server.io.server_body;
import src.streaming.core.stream_driver;

fn report_redirect_failure(destination: DiagnosticDestination, reason: const u8[:],
    hops: i64, limit: i64, history: RedirectHistory) {
        let logger = destination.logger;
        if !quill::enabled(logger, quill::ERROR) {
            return;
        }
        var hist_buf: u8[512] = [0; 512];
        let hist_len = format_redirect_history(history, hist_buf);
        var event = quill::Ev {
            fmt: logger.cfg.format,
            color: logger.use_color,
            body: [],
        };
        event.text("phase", "redirect");
        event.text("reason", reason);
        event.int("status", 502);
        event.int("hops", hops);
        event.int("max_reprocesses", limit);
        event.text("history", hist_buf[..hist_len]);
        deliver_server_diagnostic(destination, quill::ERROR, "internal redirect failure", event.body);
    }

fn driver_redirects_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_redirects_enabled<R>(driver: RoutePlan<R>&) -> bool {
    return plan_redirects_enabled(driver);
}

fn driver_redirects_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return plan_redirects_enabled(driver.plan);
}

fn driver_redirects_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return plan_redirects_enabled(driver.plan);
}

fn driver_redirects_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return plan_redirects_enabled(driver.lifecycle.plan);
}

fn driver_max_reprocesses(driver: NoState&) -> i64 {
    return DEFAULT_MAX_REPROCESSES;
}

fn driver_max_reprocesses<R>(driver: RoutePlan<R>&) -> i64 {
    return plan_max_reprocesses(driver);
}

fn driver_max_reprocesses<R, A>(driver: RouteDriver<R, A> & ) -> i64 {
    return plan_max_reprocesses(driver.plan);
}

fn driver_max_reprocesses<R, A>(driver: LifecycleDriver<R, A> & ) -> i64 {
    return plan_max_reprocesses(driver.plan);
}

fn driver_max_reprocesses<R, A, S>(driver: StreamDriver<R, A, S> & ) -> i64 {
    return plan_max_reprocesses(driver.lifecycle.plan);
}

fn driver_resolve_redirect(driver: NoState&, input: RedirectChainInput, out: RedirectResolved&) {
    out = RedirectResolved {
    };
}

fn driver_resolve_redirect<R>(driver: RoutePlan<R>&, input: RedirectChainInput, out: RedirectResolved&) {
    resolve_redirect_chain(driver, input, out);
}

fn driver_resolve_redirect<R, A>(driver: RouteDriver<R, A> & , input: RedirectChainInput, out: RedirectResolved&) {
    resolve_redirect_chain(driver.plan, input, out);
}

fn driver_resolve_redirect<R, A>(driver: LifecycleDriver<R, A> & , input: RedirectChainInput,
    out: RedirectResolved&) {
        resolve_redirect_chain(driver.plan, input, out);
    }

fn driver_resolve_redirect<R, A, S>(driver: StreamDriver<R, A, S> & , input: RedirectChainInput,
    out: RedirectResolved&) {
        resolve_redirect_chain(driver.lifecycle.plan, input, out);
    }

fn apply_resolved_head(parsed: ParsedHead, resolved: RedirectResolved&) -> ParsedHead {
    if resolved.status != RedirectStatus.Internal {
        return parsed;
    }
    var updated = parsed;
    updated.method = resolved.method_buf[..resolved.method_len];
    updated.target = resolved.target_buf[..resolved.target_len];
    if resolved.host_len > 0 {
        updated.host = resolved.host_buf[..resolved.host_len];
    }
    return updated;
}

fn admit_resolved_redirect<D>(driver: D&, parsed: ParsedHead, cap: i64, host: HostContext,
    destination: DiagnosticDestination, resolved: RedirectResolved&) -> BodyAdmission {
        let input = RedirectChainInput {
            method: parsed.method,
            target: parsed.target,
            host: host,
            is_tls: host.port == 443,
            starting_hops: 0,
        };
        driver_resolve_redirect(driver, input, resolved);
        if resolved.status == RedirectStatus.LimitExceeded {
            report_redirect_failure(destination, "reprocess_limit_exceeded",
                resolved.hops, driver_max_reprocesses(driver), resolved.history);
            return BodyAdmission {
                status: 502,
                cap: cap,
                selection: CompletionSelection.Unavailable,
                host: resolved.host_selection,
                ..
            };
        }
        if resolved.status == RedirectStatus.InvalidTarget {
            report_redirect_failure(destination, "invalid_internal_redirect",
                resolved.hops, driver_max_reprocesses(driver), resolved.history);
            return BodyAdmission {
                status: 502,
                cap: cap,
                selection: CompletionSelection.Unavailable,
                host: resolved.host_selection,
                ..
            };
        }
        if resolved.status == RedirectStatus.PathLimit {
            return BodyAdmission {
                status: 414,
                cap: cap,
                route_result: RouteMatchResult.PathLimit,
                selection: CompletionSelection.Unavailable,
                host: resolved.host_selection,
                ..
            };
        }
        if resolved.status == RedirectStatus.Internal {
            let eff_parsed = apply_resolved_head(parsed, resolved);
            let eff_host = HostContext {
                listener_id: host.listener_id,
                authority: resolved.host_buf[..resolved.host_len],
                port: if resolved.is_tls {
                    443
                } else {
                    host.port
                },
            };
            return body_admission(driver, eff_parsed, cap, eff_host);
        }
        return body_admission(driver, parsed, cap, host);
    }

fn resolve_h1_dispatch_head<D>(driver: D&, listener_id: i64, is_tls: bool,
    parsed: ParsedHead, resolved: RedirectResolved&) -> ParsedHead {
        if !driver_redirects_enabled(driver) {
            return parsed;
        }
        let host = effective_host_context(parsed, listener_id, is_tls);
        driver_resolve_redirect(driver, RedirectChainInput {
            method: parsed.method,
            target: parsed.target,
            host: host,
            is_tls: is_tls,
            starting_hops: 0,
        }, resolved);
        return apply_resolved_head(parsed, resolved);
    }

fn trigger_internal_redirect<A, S>(ctx: Context<A, S> & , target: const u8[:], status: i32 = 302) -> bool {
    if !valid_redirect_status(status) || target.len == 0 || target.len > REDIRECT_TARGET_BYTES_MAX {
        return false;
    }
    let offer = ctx.informational_output;
    if !offer {
        return false;
    }
    let slot = offer.redirect_slot;
    if !slot {
        return false;
    }
    let copied = redirect_copy_slice(slot.target_buf, target);
    if copied < 0 {
        return false;
    }
    slot.active = true;
    slot.status = status;
    slot.target_len = copied;
    return true;
}

fn reset_reprocessed_response(response: Response&) {
    response.trailer_count = 0;
    response.phase = ResponsePhase.Empty;
    response.error = ResponseError.None;
    response.status = 0;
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
