namespace silly;

import src.observability.access_log.format;
import src.observability.access_log.types;
import src.routing.types.route_types;

fn compile_access_log_formats<R>(router: Router<R>&) -> i64 {
    return compile_access_log_formats_with(router, access_log_compile);
}

fn compile_access_log_formats_with<R, Compile>(router: Router<R>&) -> i64 {
    if router.access_log_path_scopes.len == 0 {
        router.access_log_path_scopes.push(AccessLogPathScope {
                id: 0,
                parent: -1,
                host_scope: 0,
                prefix_start: 0,
                prefix_bytes: 0,
            });
    }
    var access_fields: i64 = 0;
    if router.access_log_formats.len > 0 {
        for compiled in router.access_log_formats {
            access_fields |= compiled.required_fields;
        }
        return access_fields;
    }
    for id in router.access_logs.len {
        var declaration = router.access_logs[id];
        let format = router.bytes[declaration.format_start..declaration.format_start + declaration.format_bytes];
        var format_id: i64 = -1;
        for previous in id {
            let existing = router.access_logs[previous];
            let text = router.bytes[existing.format_start..existing.format_start + existing.format_bytes];
            if text == format && existing.escape == declaration.escape {
                format_id = existing.format_id;
                break;
            }
        }
        if format_id < 0 {
            let compiled = Compile(format, declaration.escape);
            if !compiled.valid {
                route_fail(router, RouteError.InvalidAccessLog, id);
                router.issue.access_log_directive = id;
                router.issue.access_log_token = compiled.error_token;
                router.issue.access_log_token_bytes = compiled.error_bytes;
                declaration.format_id = -1;
                router.access_logs[id] = declaration;
                break;
            }
            router.access_log_formats.push(compiled);
            format_id = router.access_log_formats.len - 1;
        }
        declaration.format_id = format_id;
        router.access_logs[id] = declaration;
        access_fields |= router.access_log_formats[format_id].required_fields;
    }
    return access_fields;
}

fn prepare_access_logs<R>(router: Router<R>&) -> AccessLogPlan {
    if router.access_logs.len == 0 {
        return AccessLogPlan {
        };
    }
    if router.access_scope_overflow || router.entries.len > ACCESS_LOG_ROUTES_MAX {
        route_fail(router, RouteError.PolicyLimit);
        return AccessLogPlan {
        };
    }
    let fields = compile_access_log_formats(router);
    if router.issue.error != RouteError.None {
        return AccessLogPlan {
        };
    }
    var plan = AccessLogPlan {
        declarations: router.access_logs[..router.access_logs.len],
        bytes: router.bytes,
        formats: router.access_log_formats[..router.access_log_formats.len],
        fields: fields,
        path_scopes: router.access_log_path_scopes[..router.access_log_path_scopes.len],
        route_path_scopes: router.access_log_route_scopes[..router.access_log_route_scopes.len],
        ..
    };
    access_log_append_lineage(plan, 0, 0, plan.global_selection);
    for route_id in router.access_log_route_selections.len..router.entries.len {
        let route = router.entries[route_id];
        let selected = AccessLogPathSelection {
            host_scope: route.scope,
            path: "",
            route_id: route_id,
        };
        router.access_log_route_selections.push(select_access_lineage(plan, selected));
    }
    plan.route_selections = router.access_log_route_selections[..router.access_log_route_selections.len];
    return plan;
}

fn access_log_path(plan: AccessLogPlan, declaration_id: i64) -> const u8[:] {
    let declaration = plan.declarations[declaration_id];
    return plan.bytes[declaration.path_start..declaration.path_start + declaration.path_bytes];
}

fn access_log_format_text(plan: AccessLogPlan, declaration_id: i64) -> const u8[:] {
    let declaration = plan.declarations[declaration_id];
    return plan.bytes[declaration.format_start..declaration.format_start + declaration.format_bytes];
}

fn access_log_prefix_matches(prefix: const u8[:], path: const u8[:]) -> bool {
    if prefix.len == 0 {
        return true;
    }
    if path.len < prefix.len || path[..prefix.len] != prefix {
        return false;
    }
    return path.len == prefix.len || prefix[prefix.len - 1] == '/' || path[prefix.len] == '/';
}

fn access_log_request_path(target: const u8[:]) -> const u8[:] {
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
        start = head_byte_index(target, ':', 0) + 3 + parsed.authority.len;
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

fn access_log_path_scope(plan: AccessLogPlan, host_scope: i64, path: const u8[:], route_id: i64) -> i64 {
    if route_id >= 0 && route_id < plan.route_path_scopes.len {
        let route_scope_id = plan.route_path_scopes[route_id];
        if route_scope_id >= 0 && route_scope_id < plan.path_scopes.len
            && plan.path_scopes[route_scope_id].host_scope == host_scope {
            return route_scope_id;
        }
    }
    var selected: i64 = -1;
    var longest: i64 = -1;
    for id in plan.path_scopes.len {
        let scope = plan.path_scopes[id];
        if scope.host_scope != host_scope {
            continue;
        }
        let prefix = plan.bytes[scope.prefix_start..scope.prefix_start + scope.prefix_bytes];
        if scope.prefix_bytes > longest && access_log_prefix_matches(prefix, path) {
            selected = id;
            longest = scope.prefix_bytes;
        }
    }
    if selected >= 0 {
        return selected;
    }
    if host_scope == 0 {
        return 0;
    }
    for id in plan.path_scopes.len {
        if plan.path_scopes[id].host_scope == host_scope && plan.path_scopes[id].prefix_bytes == 0 {
            return id;
        }
    }
    return -1;
}

fn access_log_append_lineage(plan: AccessLogPlan, leaf: i64, host_scope: i64,
    result: AccessLogSelection&) {
    if leaf < 0 {
        return;
    }
    var lineage: i64[>..] = [];
    var current = leaf;
    while current >= 0 && current < plan.path_scopes.len {
        lineage.push(current);
        current = plan.path_scopes[current].parent;
    }
    var index = lineage.len;
    while index > 0 {
        index -= 1;
        let path_scope_id = lineage[index];
        let path_scope = plan.path_scopes[path_scope_id];
        if path_scope.host_scope != host_scope {
            continue;
        }
        for declaration_id in plan.declarations.len {
            let declaration = plan.declarations[declaration_id];
            if declaration.path_scope_id == path_scope_id {
                result.ids.push(declaration_id);
                result.fields |= plan.formats[declaration.format_id].required_fields;
            }
        }
    }
}

struct AccessLogPathSelection {
    host_scope: i64,
    path: const u8[:],
    route_id: i64,
}

fn select_access_lineage(plan: AccessLogPlan, selected: AccessLogPathSelection) -> AccessLogSelection {
    var result = AccessLogSelection {
    };
    if selected.host_scope == 0 {
        let leaf = access_log_path_scope(plan, 0, selected.path, selected.route_id);
        access_log_append_lineage(plan, leaf, 0, result);
    } else {
        result = plan.global_selection;
        if selected.host_scope > 0 {
            let leaf = access_log_path_scope(plan, selected.host_scope, selected.path, selected.route_id);
            access_log_append_lineage(plan, leaf, selected.host_scope, result);
        }
    }
    return result;
}

fn effective_access_logs(plan: AccessLogPlan, selected_host: HostSelection,
    target: const u8[:], route_id: i64 = -1) -> AccessLogSelection {
    if plan.declarations.len == 0 || selected_host.scope < 0 {
        return plan.global_selection;
    }
    if route_id >= 0 && route_id < plan.route_selections.len {
        let path_scope = plan.route_path_scopes[route_id];
        if path_scope >= 0 && plan.path_scopes[path_scope].host_scope == selected_host.scope {
            return plan.route_selections[route_id];
        }
    }
    return select_access_lineage(plan, AccessLogPathSelection {
            host_scope: selected_host.scope,
            path: access_log_request_path(target),
            route_id: -1,
        });
}
