// Prepared routing exposes immutable inventory and compiled segment metadata.
namespace silly;

import.route_types;

fn host_bytes_less(left: const u8[:], right: const u8[:]) -> bool {
    let limit = if left.len < right.len {
        left.len
    } else {
        right.len
    };
    for index in limit {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
    }
    return left.len < right.len;
}

fn host_binding_before(bytes: const u8[:], left: HostBinding, right: HostBinding) -> bool {
    if left.listener_id != right.listener_id {
        return left.listener_id < right.listener_id;
    }
    if left.kind != right.kind {
        return left.kind == HostPatternKind.Exact;
    }
    if left.kind == HostPatternKind.Wildcard && left.label_count != right.label_count {
        return left.label_count > right.label_count;
    }
    let left_key = bytes[left.key_start..left.key_start + left.key_bytes];
    let right_key = bytes[right.key_start..right.key_start + right.key_bytes];
    if left_key != right_key {
        return host_bytes_less(left_key, right_key);
    }
    if (left.port >= 0) != (right.port >= 0) {
        return left.port >= 0;
    }
    if left.port != right.port {
        return left.port < right.port;
    }
    return left.scope < right.scope;
}

fn sort_host_bindings<R>(router: Router<R>&) {
    let count = router.host_bindings.len;
    for index in 1..count {
        let candidate = router.host_bindings[index];
        var pos = index;
        while pos > 0 && host_binding_before(router.bytes, candidate, router.host_bindings[pos - 1]) {
            router.host_bindings[pos] = router.host_bindings[pos - 1];
            pos -= 1;
        }
        router.host_bindings[pos] = candidate;
    }
}

fn build_host_listeners<R>(router: Router<R>&) -> ListenerHostIndex[HOST_LISTENERS_MAX] {
    var listeners: ListenerHostIndex[HOST_LISTENERS_MAX] = [ListenerHostIndex {
        }; HOST_LISTENERS_MAX];
    for listener_id in HOST_LISTENERS_MAX {
        let def = router.listener_defaults[listener_id];
        listeners[listener_id].default_scope = def;
        listeners[listener_id].has_default = def >= 0;
    }
    var index = 0;
    while index < router.host_bindings.len {
        let listener_id = router.host_bindings[index].listener_id;
        let start = index;
        while index < router.host_bindings.len && router.host_bindings[index].listener_id == listener_id {
            index += 1;
        }
        if listener_id >= 0 && listener_id < HOST_LISTENERS_MAX {
            listeners[listener_id].binding_start = start;
            listeners[listener_id].binding_count = index - start;
        }
    }
    return listeners;
}

fn prepare<R>(router: Router<R>&) -> RoutePlan<R> {
    if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    }
    router.prepared = true;
    host_scope_root(router);
    sort_host_bindings(router);
    let host_listeners = build_host_listeners(router);
    return RoutePlan<R> {
        entries: router.entries,
        segments: router.segments,
        bytes: router.bytes,
        limits: router.limits,
        issue: router.issue,
        response_policies: router.response_policies,
        host_scopes: router.host_scopes[..router.host_scopes.len],
        host_bindings: router.host_bindings[..router.host_bindings.len],
        host_listeners: host_listeners,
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

// Scope registry is derived from the route declarations that were accepted by
// this prepared plan. Consumers can validate startup associations without
// maintaining a second list of scope names.
fn host_scope_registry<R>(plan: RoutePlan<R>) -> HostScopeRegistry {
    return HostScopeRegistry {
        scopes: plan.host_scopes,
        bytes: plan.bytes,
    };
}

fn host_scope_registered(registry: HostScopeRegistry, name: const u8[:]) -> bool {
    if name.len == 0 {
        return false;
    }
    for index in 1..registry.scopes.len {
        let scope = registry.scopes[index];
        if registry.bytes[scope.name_start..scope.name_start + scope.name_bytes] == name {
            return true;
        }
    }
    return false;
}

// Canonical host name for a committed HostSelection, borrowed from the prepared plan.
fn selected_host_name<R>(plan: RoutePlan<R>, sel: HostSelection) -> const u8[:] {
    if sel.status == HostSelectStatus.Unmatched || sel.scope < 0 {
        return "";
    }
    return host_scope_name(plan, sel.scope);
}

// Number of routes owned by a scope; the unscoped group is scope 0.
fn host_scope_route_count<R>(plan: RoutePlan<R>, scope: i64) -> i64 {
    if scope < 0 || scope >= plan.host_scopes.len {
        return 0;
    }
    return plan.host_scopes[scope].route_count;
}
