namespace silly;

import src.routing.types.route_compile;
import src.routing.types.route_plan;
import src.routing.types.route_prefix;
import src.routing.types.route_types;

fn request_authority(target: u8[:], fields: HeaderView[:]) -> const u8[:] {
    var parsed = ParsedHead {
        method: "GET",
        target: target,
        ..
    };
    if validate_target(parsed) == HeadResult.Complete && parsed.target_form == TargetForm.Absolute {
        return parsed.authority;
    }
    for field in fields {
        if header_name_equal(field.name, "Host") {
            return trim_http_space(field.value);
        }
    }
    return "";
}

fn effective_host_context(parsed: ParsedHead, listener_id: i64, is_tls: bool) -> HostContext {
    if parsed.target_form == TargetForm.Absolute {
        return HostContext {
            listener_id: listener_id,
            authority: parsed.authority,
            port: if parsed.target_scheme == TargetScheme.Https {
                443
            } else {
                80
            },
        };
    }
    let default_port: i64 = if is_tls {
        443
    } else {
        80
    };
    if parsed.target_form == TargetForm.Authority {
        return HostContext {
            listener_id: listener_id,
            authority: if parsed.host.len > 0 {
                parsed.host
            } else {
                parsed.authority
            },
            port: default_port,
        };
    }
    return HostContext {
        listener_id: listener_id,
        authority: parsed.host,
        port: default_port,
    };
}

fn host_binding_matches(key: const u8[:], kind: HostPatternKind, norm_name: u8[:], ip_literal: bool) -> bool {
    if kind == HostPatternKind.Exact {
        return key == norm_name;
    }
    return !ip_literal && norm_name.len > key.len + 1
        && norm_name[norm_name.len - key.len - 1] == '.'
        && norm_name[norm_name.len - key.len..] == key;
}

fn host_select<R>(plan: RoutePlan<R>, host: HostContext) -> HostSelection {
    if plan.issue.error != RouteError.None || host.listener_id < 0 || host.listener_id >= HOST_LISTENERS_MAX {
        return HostSelection {
        };
    }
    let listener = plan.host_listeners[host.listener_id];
    var norm_buf: u8[255] = [0; 255];
    let parsed = parse_request_authority(host.authority, norm_buf);
    let eff_port = if parsed.port >= 0 {
        parsed.port
    } else {
        host.port
    };
    if parsed.valid && parsed.key_len <= plan.limits.host_bytes_max {
        let norm_name = norm_buf[..parsed.key_len];
        let end = listener.binding_start + listener.binding_count;
        for index in listener.binding_start..end {
            let binding = plan.host_bindings[index];
            if binding.port >= 0 && binding.port != eff_port {
                continue;
            }
            let key = plan.bytes[binding.key_start..binding.key_start + binding.key_bytes];
            if host_binding_matches(key, binding.kind, norm_name, parsed.ip_literal) {
                return HostSelection {
                    status: HostSelectStatus.MatchedBinding,
                    scope: binding.scope,
                    binding_id: index,
                };
            }
        }
    }
    if listener.has_default {
        return HostSelection {
            status: HostSelectStatus.DefaultScope,
            scope: listener.default_scope,
            binding_id: -1,
        };
    }
    if plan.host_scopes.len <= 1 && plan.host_bindings.len == 0 {
        return HostSelection {
            status: HostSelectStatus.LegacyScope,
            scope: 0,
            binding_id: -1,
        };
    }
    return HostSelection {
    };
}

fn host_scope<R>(plan: RoutePlan<R>, host: HostContext) -> i64 {
    let selected = host_select(plan, host);
    return if selected.scope >= 0 {
        selected.scope
    } else {
        0
    };
}

fn route_request_path(target: u8[:]) -> const u8[:] {
    var parsed = ParsedHead {
        method: "GET",
        target: target,
        ..
    };
    if validate_target(parsed) != HeadResult.Complete {
        return "";
    }
    var start: i64 = 0;
    if parsed.target_form == TargetForm.Absolute {
        if parsed.target_scheme == TargetScheme.Http {
            start = 7 + parsed.authority.len;
        } else {
            start = 8 + parsed.authority.len;
        }
        if start < target.len && target[start] != '/' {
            return "/";
        }
    }
    var end = target.len;
    for index in start..target.len {
        if target[index] == '?' {
            end = index;
            break;
        }
    }
    return if start == end {
        "/"
    } else {
        target[start..end]
    };
}

fn route_request_check(path: u8[:], limits: RouteLimits) -> RouteMatchResult {
    if path.len > limits.path_bytes_max {
        return RouteMatchResult.PathLimit;
    }
    if !route_path_syntax(path) {
        return RouteMatchResult.InvalidPath;
    }
    var count: i64 = 0;
    for byte in path {
        if byte == '/' {
            count += 1;
        }
    }
    if path.len == 1 {
        count = 0;
    }
    return if count > limits.segments_max {
        RouteMatchResult.SegmentLimit
    } else {
        RouteMatchResult.Matched
    };
}

fn match_route<R>(plan: RoutePlan<R>, method: u8[:], target: u8[:]) -> RouteMatch {
    return match_scoped_route(plan, 0, method, target);
}

fn match_host_route<R>(plan: RoutePlan<R>, host: HostContext, method: u8[:], target: u8[:]) -> RouteMatch {
    return match_scoped_route(plan, host_scope(plan, host), method, target);
}

fn match_connect_route<R>(plan: RoutePlan<R>, scope: i64, target: u8[:]) -> RouteMatch {
    if target.len > plan.limits.path_bytes_max {
        return RouteMatch {
            result: RouteMatchResult.PathLimit,
            scope: scope,
        };
    }
    if target.len > 0 && target[0] == '/' {
        let path = route_request_path(target);
        let check = route_request_check(path, plan.limits);
        if check != RouteMatchResult.Matched {
            return RouteMatch {
                result: check,
                scope: scope,
            };
        }
        if (plan.status_modules & ROUTE_ALLOW_CONNECT_BIT) == 0 {
            return RouteMatch {
                result: RouteMatchResult.MethodNotAllowed,
                scope: scope,
            };
        }
        var result = route_select(plan, scope, "CONNECT", path);
        if result.route_id >= 0 && plan.entries[result.route_id].captures > plan.limits.captures_max {
            result.result = RouteMatchResult.CaptureLimit;
        }
        return result;
    }
    var parsed = ParsedHead {
        method: "CONNECT",
        target: target,
        ..
    };
    if validate_target(parsed) != HeadResult.Complete {
        return RouteMatch {
            result: RouteMatchResult.InvalidPath,
            scope: scope,
        };
    }
    if (plan.status_modules & ROUTE_ALLOW_CONNECT_BIT) == 0 {
        return RouteMatch {
            result: RouteMatchResult.MethodNotAllowed,
            scope: scope,
        };
    }
    let explicit = route_find(plan, scope, "/", "CONNECT", false);
    if explicit >= 0 {
        return RouteMatch {
            result: if plan.entries[explicit].captures > plan.limits.captures_max {
                RouteMatchResult.CaptureLimit
            } else {
                RouteMatchResult.Matched
            },
            route_id: explicit,
            scope: scope,
        };
    }
    let prefixed = prefix_select(plan, scope, "/");
    if prefixed.result == RouteMatchResult.Matched {
        return prefixed;
    }
    return RouteMatch {
        result: RouteMatchResult.MethodNotAllowed,
        scope: scope,
    };
}

fn match_scoped_route<R>(plan: RoutePlan<R>, scope: i64, method: u8[:], target: u8[:]) -> RouteMatch {
    if plan.issue.error != RouteError.None {
        return RouteMatch {
            result: RouteMatchResult.InvalidPlan,
            ..
        };
    }
    if method.len > plan.limits.method_bytes_max || !valid_header_name(method) {
        return RouteMatch {
            result: RouteMatchResult.InvalidMethod,
            scope: scope,
        };
    }
    if method == "CONNECT" {
        return match_connect_route(plan, scope, target);
    }
    let path = route_request_path(target);
    let check = route_request_check(path, plan.limits);
    if check != RouteMatchResult.Matched {
        return RouteMatch {
            result: check,
            scope: scope,
        };
    }
    var result = route_select(plan, scope, method, path);
    if result.route_id >= 0 && plan.entries[result.route_id].captures > plan.limits.captures_max {
        result.result = RouteMatchResult.CaptureLimit;
    }
    return result;
}

fn route_select<R>(plan: RoutePlan<R>, scope: i64, method: u8[:], path: u8[:]) -> RouteMatch {
    var selected = route_find(plan, scope, path, method, true);
    if selected < 0 && method == "HEAD" {
        let get = route_find(plan, scope, path, "GET", false);
        if get >= 0 && plan.entries[get].policy.head_from_get {
            selected = get;
        }
    }
    if selected >= 0 {
        return RouteMatch {
            result: RouteMatchResult.Matched,
            route_id: selected,
            scope: scope,
        };
    }
    selected = route_find(plan, scope, path, "", false);
    var result = RouteMatch {
        scope: scope,
    };
    if selected >= 0 {
        let policy = plan.entries[selected].policy;
        if method == "OPTIONS" && policy.automatic_options {
            result.result = RouteMatchResult.GeneratedOptions;
            result.route_id = selected;
        } else if policy.method_not_allowed {
            result.result = RouteMatchResult.MethodNotAllowed;
            result.route_id = selected;
        }
    }
    if result.result == RouteMatchResult.NotFound {
        return prefix_select(plan, scope, path);
    }
    return result;
}

fn route_scope_first<R>(plan: RoutePlan<R>, scope: i64) -> i64 {
    if scope < 0 || scope >= plan.host_scopes.len {
        return -1;
    }
    return plan.host_scopes[scope].first_route;
}

fn route_find<R>(plan: RoutePlan<R>, scope: i64, path: u8[:], method: u8[:], accept_any: bool) -> i64 {
    var selected: i64 = -1;
    var index = route_scope_first(plan, scope);
    while index >= 0 {
        let registered = route_method(plan, index);
        if !plan.entries[index].is_prefix
            && (method.len == 0 || registered == method || (accept_any && registered.len == 0))
            && route_entry_matches(plan, plan.entries[index], path) {
                if selected < 0 || route_precedes(plan, index, selected) {
                    selected = index;
                }
        }
        index = plan.entries[index].scope_next;
    }
    return selected;
}

fn route_segment_end(path: u8[:], start: i64) -> i64 {
    for index in start..path.len {
        if path[index] == '/' {
            return index;
        }
    }
    return path.len;
}

fn route_entry_matches<R>(plan: RoutePlan<R>, entry: RouteEntry<R>, path: u8[:]) -> bool {
    var cursor: i64 = 1;
    for index in entry.segment_start..entry.segment_start + entry.segment_count {
        let segment = plan.segments[index];
        if segment.kind == RouteSegmentKind.CatchAll {
            return true;
        }
        if cursor > path.len {
            return false;
        }
        let end = route_segment_end(path, cursor);
        if segment.kind == RouteSegmentKind.Capture {
            if end == cursor {
                return false;
            }
        } else if plan.bytes[segment.start..segment.start + segment.bytes] != path[cursor..end] {
            return false;
        }
        cursor = end + 1;
    }
    return if entry.segment_count == 0 {
        path == "/"
    } else {
        cursor == path.len + 1
    };
}

fn route_precedes<R>(plan: RoutePlan<R>, candidate: i64, selected: i64) -> bool {
    let a = plan.entries[candidate];
    let b = plan.entries[selected];
    let shared = if a.segment_count < b.segment_count {
        a.segment_count
    } else {
        b.segment_count
    };
    for index in shared {
        let left = route_segment_rank(plan.segments[a.segment_start + index].kind);
        let right = route_segment_rank(plan.segments[b.segment_start + index].kind);
        if left != right {
            return left > right;
        }
    }
    if a.segment_count != b.segment_count {
        return a.segment_count < b.segment_count;
    }
    return a.method_bytes > 0 && b.method_bytes == 0;
}

fn route_segment_rank(kind: RouteSegmentKind) -> i32 {
    var rank: i32 = 0;
    match kind {
        Literal => {
            rank = 2;
        },
        Capture => {
            rank = 1;
        },
        CatchAll => {
            rank = 0;
        },
    }
    return rank;
}

fn route_capture<R>(plan: RoutePlan<R>, route_id: i64, target: u8[:], name: u8[:]) -> FieldValue {
    if route_id < 0 || route_id >= plan.entries.len || plan.issue.error != RouteError.None {
        return FieldValue {
        };
    }
    let path = route_request_path(target);
    let entry = plan.entries[route_id];
    if route_request_check(path, plan.limits) != RouteMatchResult.Matched
        || entry.captures > plan.limits.captures_max
        || !route_entry_matches(plan, entry, path) {
            return FieldValue {
            };
    }
    var cursor: i64 = 1;
    var value = FieldValue {
    };
    for index in entry.segment_start..entry.segment_start + entry.segment_count {
        let segment = plan.segments[index];
        let start = if cursor > path.len {
            path.len
        } else {
            cursor
        };
        let end = if segment.kind == RouteSegmentKind.CatchAll {
            path.len
        } else {
            route_segment_end(path, start)
        };
        if segment.kind != RouteSegmentKind.Literal
            && plan.bytes[segment.start..segment.start + segment.bytes] == name {
                value = FieldValue {
                    present: true,
                    value: path[start..end]
                };
        }
        cursor = end + 1;
    }
    return value;
}
