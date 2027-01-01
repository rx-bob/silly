namespace silly;

import .cors;
import .cors_config;
import .cors_types;
import .header_rewrite.header_rewrite;
import .header_rewrite.header_rewrite_types;
import .response_policy_types;
import src.handlers.state;
import src.http.parser.http_head_types;
import src.observability.status.options;
import src.request.headers.headers;
import src.response.response;
import src.routing.server.route_driver;
import src.routing.server.route_policy;
import src.routing.types.route_compile;
import src.routing.types.route_match;
import src.routing.types.route_types;
import src.runtime.lifecycle.lifecycle_driver;
import src.server.io.server_body;
import src.streaming.core.stream_driver;

fn response_policy_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if router.response_policies.len >= router.limits.response_policies_max {
        route_fail(router, RouteError.PolicyLimit);
    } else if !literal_policy_prefix(router) {
        route_fail(router, RouteError.InvalidPolicy);
    }
    return router.issue.error == RouteError.None;
}

fn literal_policy_prefix<R>(router: Router<R>&) -> bool {
    if router.prefix_bytes == 0 {
        return true;
    }
    let prefix = router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes];
    var segments: RouteSegment[>..] = [];
    if compile_route_segments(segments, prefix, router.limits) != RouteError.None {
        return false;
    }
    for segment in segments {
        if segment.kind != RouteSegmentKind.Literal {
            return false;
        }
    }
    return true;
}

fn inherited_response_policy<R>(router: Router<R>&) -> ResponsePolicyEntry {
    var policy = ResponsePolicyEntry {
        prefix_start: router.prefix_start,
        prefix_bytes: router.prefix_bytes,
        scope: router.current_scope,
        ..
    };
    if router.current_response_policy >= 0 {
        let prev = router.response_policies[router.current_response_policy];
        policy.error_policy = prev.error_policy;
        policy.cors = prev.cors;
        policy.compress_declared = prev.compress_declared;
        policy.min_size_declared = prev.min_size_declared;
        policy.compression = prev.compression;
    }
    return policy;
}

fn cors<R>(router: Router<R>&, policy: CorsPolicy) {
    if !response_policy_ready(router) {
        return;
    }
    let compiled = compile_cors(policy);
    if compiled.error != ResponseError.None {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var entry = inherited_response_policy(router);
    entry.cors = compiled;
    router.current_response_policy = router.response_policies.len;
    router.response_policies.push(entry);
}

fn error_policy<R>(router: Router<R>&, tag: i64) {
    if !response_policy_ready(router) {
        return;
    }
    if tag < 0 {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var entry = inherited_response_policy(router);
    entry.error_policy = tag;
    router.current_response_policy = router.response_policies.len;
    router.response_policies.push(entry);
}

fn request_errors<R>(router: Router<R>&, setting: RequestErrorLog) {
    if !response_policy_ready(router) {
        return;
    }
    var entry = inherited_response_policy(router);
    entry.request_errors = setting;
    router.current_response_policy = router.response_policies.len;
    router.response_policies.push(entry);
}

fn global_request_errors<R>(plan: RoutePlan<R>) -> bool {
    var emit = true;
    for entry in plan.response_policies {
        if entry.scope == 0 && entry.prefix_bytes == 0 && entry.request_errors != RequestErrorLog.Inherit {
            emit = entry.request_errors == RequestErrorLog.On;
        }
    }
    return emit;
}

fn selected_request_errors<R>(plan: RoutePlan<R>, scope: i64, path: u8[:]) -> bool {
    var emit = global_request_errors(plan);
    var length: i64 = -1;
    for entry in plan.response_policies {
        if entry.scope != scope || entry.request_errors == RequestErrorLog.Inherit {
            continue;
        }
        let prefix = plan.bytes[entry.prefix_start..entry.prefix_start + entry.prefix_bytes];
        if entry.prefix_bytes >= length && (entry.prefix_bytes == 0 || response_policy_prefix(prefix, path)) {
            emit = entry.request_errors == RequestErrorLog.On;
            length = entry.prefix_bytes;
        }
    }
    return emit;
}

fn global_request_errors(driver: NoState&) -> bool {
    return true;
}

fn global_request_errors<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return global_request_errors(driver.plan);
}

fn global_request_errors<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return global_request_errors(driver.plan);
}

fn response_policy_prefix(prefix: u8[:], path: u8[:]) -> bool {
    if prefix.len == 0 || prefix == "/" {
        return path.len > 0 && path[0] == '/';
    }
    return path.len >= prefix.len && path[..prefix.len] == prefix
        && (path.len == prefix.len || path[prefix.len] == '/');
}

fn scoped_response_policy<R>(plan: RoutePlan<R>, scope: i64, path: u8[:]) -> i64 {
    var selected: i64 = -1;
    var length: i64 = -1;
    for index in plan.response_policies.len {
        let entry = plan.response_policies[index];
        if entry.scope != scope {
            continue;
        }
        let prefix = plan.bytes[entry.prefix_start..entry.prefix_start + entry.prefix_bytes];
        if entry.prefix_bytes >= length && response_policy_prefix(prefix, path) {
            selected = index;
            length = entry.prefix_bytes;
        }
    }
    return selected;
}

fn response_policy_for_match<R>(plan: RoutePlan<R>, selected: RouteMatch,
    method: u8[:], target: u8[:], fields: HeaderView[:], host_only: bool = false) -> ResponsePolicyState {
        var state = ResponsePolicyState {
            emit_request_errors: global_request_errors(plan),
            server_timing: global_server_timing(plan),
            ..
        };
        if selected.result == RouteMatchResult.InvalidPlan {
            state.rewrite_leaf = 0;
            state.rewrite_final = header_rewrite_program(plan, 0, HeaderRewritePhase.Final);
            state.rewrite_early = header_rewrite_program(plan, 0, HeaderRewritePhase.Early);
            state.error = ResponseError.InvalidState;
            return state;
        }
        let path = if method == "CONNECT" && (target.len == 0 || target[0] != '/') {
            "/"
        } else {
            route_request_path(target)
        };
        if route_request_check(path, plan.limits) != RouteMatchResult.Matched {
            let leaf = header_rewrite_leaf(plan, selected.scope, -1, "");
            state.rewrite_leaf = leaf;
            state.rewrite_final = header_rewrite_program(plan, leaf, HeaderRewritePhase.Final);
            state.rewrite_early = header_rewrite_program(plan, leaf, HeaderRewritePhase.Early);
            state.emit_request_errors = selected_request_errors(plan, selected.scope, "");
            state.server_timing = selected_server_timing(plan, selected.scope, "");
            return state;
        }
        let route_facts = selected.result == RouteMatchResult.Matched
            || selected.result == RouteMatchResult.NotFound || selected.result == RouteMatchResult.GeneratedOptions
            || selected.result == RouteMatchResult.MethodNotAllowed;
        let leaf = if host_only || !route_facts {
            header_rewrite_leaf(plan, selected.scope, -1, "")
        } else {
            header_rewrite_leaf(plan, selected.scope, selected.route_id, path)
        };
        state.rewrite_leaf = leaf;
        state.rewrite_final = header_rewrite_program(plan, leaf, HeaderRewritePhase.Final);
        state.rewrite_early = header_rewrite_program(plan, leaf, HeaderRewritePhase.Early);
        state.emit_request_errors = selected_request_errors(plan, selected.scope, path);
        state.server_timing = if selected.route_id >= 0 {
            plan.entries[selected.route_id].server_timing
        } else {
            selected_server_timing(plan, selected.scope, path)
        };
        let index = if selected.route_id >= 0 {
            plan.entries[selected.route_id].response_policy
        } else {
            scoped_response_policy(plan, selected.scope, path)
        };
        if index >= 0 && index < plan.response_policies.len {
            let entry = plan.response_policies[index];
            state.error_policy = entry.error_policy;
            if selected.route_id < 0 || plan.entries[selected.route_id].status_view == StatusView.None {
                state.cors = decide_cors(entry.cors, method, fields);
            }
        }
        if index >= 0 && index < plan.response_policies.len && selected.result == RouteMatchResult.MethodNotAllowed {
            state.method_not_allowed = true;
            var allow: u8[>..] = [];
            state.error = route_allow_scoped(allow, plan, selected.scope, target, state.allow.cap);
            if state.error == ResponseError.None {
                state.allow.append(allow);
            }
        }
        return state;
    }

fn response_policy<R>(plan: RoutePlan<R>, method: u8[:], target: u8[:], fields: HeaderView[:]) -> ResponsePolicyState {
    let selected = match_route(plan, method, target);
    return response_policy_for_match(plan, selected, method, target, fields);
}

fn flat_response_policy(policy: ResponsePolicyState) -> FlatResponsePolicyState {
    return FlatResponsePolicyState {
        emit_request_errors: policy.emit_request_errors,
        server_timing: policy.server_timing,
        error: policy.error,
        error_policy: policy.error_policy,
        cors: policy.cors,
        allow: policy.allow,
        method_not_allowed: policy.method_not_allowed,
    };
}

fn full_response_policy<R>(policy: FlatResponsePolicyState, plan: RoutePlan<R>&, leaf: i64) -> ResponsePolicyState {
    return ResponsePolicyState {
        rewrite_leaf: leaf,
        rewrite_final: header_rewrite_program(plan, leaf, HeaderRewritePhase.Final),
        rewrite_early: header_rewrite_program(plan, leaf, HeaderRewritePhase.Early),
        emit_request_errors: policy.emit_request_errors,
        server_timing: policy.server_timing,
        error: policy.error,
        error_policy: policy.error_policy,
        cors: policy.cors,
        allow: policy.allow,
        method_not_allowed: policy.method_not_allowed,
    };
}

fn full_response_policy<R, A>(policy: FlatResponsePolicyState, driver: RouteDriver<R, A> & ,
    leaf: i64) -> ResponsePolicyState {
        return full_response_policy(policy, driver.plan, leaf);
    }

fn full_response_policy<R, A>(policy: FlatResponsePolicyState, driver: LifecycleDriver<R, A> & ,
    leaf: i64) -> ResponsePolicyState {
        return full_response_policy(policy, driver.plan, leaf);
    }

fn full_response_policy(policy: FlatResponsePolicyState, driver: NoState&, leaf: i64) -> ResponsePolicyState {
    return ResponsePolicyState {
        rewrite_leaf: leaf,
        emit_request_errors: policy.emit_request_errors,
        server_timing: policy.server_timing,
        error: policy.error,
        error_policy: policy.error_policy,
        cors: policy.cors,
        allow: policy.allow,
        method_not_allowed: policy.method_not_allowed,
    };
}

fn resolve_response_policy(driver: NoState&, parsed: ParsedHead, fields: HeaderView[:]) -> ResponsePolicyState {
    return ResponsePolicyState {
    };
}

fn resolve_response_policy<R>(driver: RoutePlan<R>&, parsed: ParsedHead,
    fields: HeaderView[:]) -> ResponsePolicyState {
        return response_policy(driver, parsed.method, parsed.target, fields);
    }

fn resolve_response_policy<R, A>(driver: RouteDriver<R, A> & , parsed: ParsedHead,
    fields: HeaderView[:]) -> ResponsePolicyState {
        return resolve_response_policy(driver.plan, parsed, fields);
    }

fn resolve_response_policy<R, A>(driver: LifecycleDriver<R, A> & , parsed: ParsedHead,
    fields: HeaderView[:]) -> ResponsePolicyState {
        return resolve_response_policy(driver.plan, parsed, fields);
    }

fn resolve_response_policy(driver: NoState&, parsed: ParsedHead, fields: HeaderView[:],
    admission: BodyAdmission) -> ResponsePolicyState {
        return ResponsePolicyState {
        };
    }

fn resolve_response_policy<R>(driver: RoutePlan<R>&, parsed: ParsedHead,
    fields: HeaderView[:], admission: BodyAdmission) -> ResponsePolicyState {
        if admission.host.status == HostSelectStatus.Unmatched {
            return ResponsePolicyState {
                rewrite_leaf: 0,
                rewrite_final: header_rewrite_program(driver, 0, HeaderRewritePhase.Final),
                rewrite_early: header_rewrite_program(driver, 0, HeaderRewritePhase.Early),
                emit_request_errors: global_request_errors(driver),
                server_timing: global_server_timing(driver),
                ..
            };
        }
        return response_policy_for_match(driver, RouteMatch {
            result: admission.route_result,
            route_id: admission.policy_route_id,
            scope: admission.host.scope,
        }, parsed.method, parsed.target, fields, admission.status == 400 || admission.status == 421);
    }

fn resolve_response_policy<R, A>(driver: RouteDriver<R, A> & , parsed: ParsedHead,
    fields: HeaderView[:], admission: BodyAdmission) -> ResponsePolicyState {
        return resolve_response_policy(driver.plan, parsed, fields, admission);
    }

fn resolve_response_policy<R, A>(driver: LifecycleDriver<R, A> & , parsed: ParsedHead,
    fields: HeaderView[:], admission: BodyAdmission) -> ResponsePolicyState {
        return resolve_response_policy(driver.plan, parsed, fields, admission);
    }

fn server_timing<R>(router: Router<R>&, mode: ServerTiming) {
    if !response_policy_ready(router) {
        return;
    }
    for previous in router.response_policies {
        if previous.timing_declared && previous.scope == router.current_scope
            && previous.prefix_bytes == router.prefix_bytes
            && router.bytes[previous.prefix_start..previous.prefix_start + previous.prefix_bytes]
            == router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes] {
                route_fail(router, RouteError.InvalidPolicy);
                return;
        }
    }
    var entry = inherited_response_policy(router);
    entry.timing_declared = true;
    entry.server_timing = mode;
    router.current_response_policy = router.response_policies.len;
    router.response_policies.push(entry);
}

fn global_server_timing<R>(plan: RoutePlan<R>) -> ServerTiming {
    if !plan.server_timing_enabled {
        return ServerTiming.Off;
    }
    var mode = ServerTiming.Off;
    for entry in plan.response_policies {
        if entry.timing_declared && entry.scope == 0 && entry.prefix_bytes == 0 {
            mode = entry.server_timing;
        }
    }
    return mode;
}

fn selected_server_timing<R>(plan: RoutePlan<R>, scope: i64, path: u8[:]) -> ServerTiming {
    if !plan.server_timing_enabled {
        return ServerTiming.Off;
    }
    var mode = global_server_timing(plan);
    var length: i64 = -1;
    for entry in plan.response_policies {
        if !entry.timing_declared || entry.scope != scope || entry.prefix_bytes < length {
            continue;
        }
        let prefix = plan.bytes[entry.prefix_start..entry.prefix_start + entry.prefix_bytes];
        if entry.prefix_bytes == 0 || response_policy_prefix(prefix, path) {
            mode = entry.server_timing;
            length = entry.prefix_bytes;
        }
    }
    return mode;
}

fn server_timing_any<R>(plan: RoutePlan<R>) -> bool {
    return plan.server_timing_enabled;
}

fn global_server_timing(driver: NoState&) -> ServerTiming {
    return ServerTiming.Off;
}

fn global_server_timing<R, A>(driver: RouteDriver<R, A> & ) -> ServerTiming {
    return global_server_timing(driver.plan);
}

fn global_server_timing<R, A>(driver: LifecycleDriver<R, A> & ) -> ServerTiming {
    return global_server_timing(driver.plan);
}

fn global_server_timing<R, A, S>(driver: StreamDriver<R, A, S> & ) -> ServerTiming {
    return global_server_timing(driver.lifecycle.plan);
}

fn server_timing_any(driver: NoState&) -> bool {
    return false;
}

fn server_timing_any<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return server_timing_any(driver.plan);
}

fn server_timing_any<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return server_timing_any(driver.plan);
}

fn server_timing_any<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return server_timing_any(driver.lifecycle.plan);
}
