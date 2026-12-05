// Prepared routing exposes immutable inventory and compiled segment metadata.
namespace silly;

import.route_types;

fn prepare<R>(router: Router<R>&) -> RoutePlan<R> {
    if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    }
    router.prepared = true;
    host_scope_root(router);
    return RoutePlan<R> {
        entries: router.entries,
        segments: router.segments,
        bytes: router.bytes,
        limits: router.limits,
        issue: router.issue,
        response_policies: router.response_policies,
        host_scopes: router.host_scopes[..router.host_scopes.len],
        host_bindings: router.host_bindings[..router.host_bindings.len],
    };
}

fn route_path<R>(plan: RoutePlan<R>, route_id: i64) -> const u8[:] {
    assert(route_id >= 0);
    assert(route_id < plan.entries.len);
    let entry = plan.entries[route_id];
    return plan.bytes[entry.path_start..entry.path_start + entry.path_bytes];
}

fn route_method<R>(plan: RoutePlan<R>, route_id: i64) -> const u8[:] {
    assert(route_id >= 0);
    assert(route_id < plan.entries.len);
    let entry = plan.entries[route_id];
    return plan.bytes[entry.method_start..entry.method_start + entry.method_bytes];
}

// Startup name of a scope; the unscoped group (scope 0) has no name.
fn host_scope_name<R>(plan: RoutePlan<R>, scope: i64) -> const u8[:] {
    if scope < 0 || scope >= plan.host_scopes.len {
        return "";
    }
    let named = plan.host_scopes[scope];
    return plan.bytes[named.name_start..named.name_start + named.name_bytes];
}

// Number of routes owned by a scope; the unscoped group is scope 0.
fn host_scope_route_count<R>(plan: RoutePlan<R>, scope: i64) -> i64 {
    if scope < 0 || scope >= plan.host_scopes.len {
        return 0;
    }
    return plan.host_scopes[scope].route_count;
}
