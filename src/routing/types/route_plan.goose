namespace silly;

import src.policy.dos_detector.dos_types;
import src.policy.header_rewrite.header_rewrite;
import src.policy.throttle_response.throttle_router;
import src.routing.error_doc.error_doc_register;
import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_register;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_register;
import src.routing.reproxy.reproxy_types;
import src.routing.types.access_log_plan;
import src.routing.types.route_prefix;
import src.routing.types.route_types;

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

fn prepare_prefix_scopes<R>(router: Router<R>&) {
    sort_prefix_index(router.entries, router.prefix_index);
    for scope in router.host_scopes.len {
        router.host_scopes[scope].prefix_start = 0;
        router.host_scopes[scope].prefix_count = 0;
    }
    for index in router.prefix_index.len {
        let scope = router.entries[router.prefix_index[index]].scope;
        if router.host_scopes[scope].prefix_count == 0 {
            router.host_scopes[scope].prefix_start = index;
        }
        router.host_scopes[scope].prefix_count += 1;
    }
}

fn plan_acl_enabled<R>(plan: RoutePlan<R>&) -> bool {
    return (plan.status_modules & ROUTE_ACL_ENABLED_BIT) != 0;
}

fn plan_basic_auth_enabled<R>(plan: RoutePlan<R>&) -> bool {
    return (plan.status_modules & ROUTE_BASIC_AUTH_ENABLED_BIT) != 0;
}

fn driver_basic_auth_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_basic_auth_enabled<R>(driver: RoutePlan<R>&) -> bool {
    return plan_basic_auth_enabled(driver);
}

fn driver_basic_auth_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return plan_basic_auth_enabled(driver.plan);
}

fn driver_basic_auth_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return plan_basic_auth_enabled(driver.plan);
}

fn driver_basic_auth_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return driver_basic_auth_enabled(driver.lifecycle);
}

fn plan_dos_detector_enabled<R>(plan: RoutePlan<R>&) -> bool {
    return (plan.status_modules & ROUTE_DOS_DETECTOR_ENABLED_BIT) != 0;
}

fn plan_policy_bits(selections: const HeaderRewriteSelection[:], bytes: const u8[:]) -> i64 {
    let basic_auth_bit = if plan_has_basic_auth(selections, bytes) {
        ROUTE_BASIC_AUTH_ENABLED_BIT
    } else {
        0
    };
    return basic_auth_bit | plan_dos_detector_bit(selections, bytes) | plan_throttle_response_bit(selections);
}

fn plan_throttle_response_enabled<R>(plan: RoutePlan<R>&) -> bool {
    return (plan.status_modules & ROUTE_THROTTLE_RESPONSE_ENABLED_BIT) != 0;
}

fn driver_throttle_response_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_throttle_response_enabled<R>(driver: RoutePlan<R>&) -> bool {
    return plan_throttle_response_enabled(driver);
}

fn driver_throttle_response_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return plan_throttle_response_enabled(driver.plan);
}

fn driver_throttle_response_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return plan_throttle_response_enabled(driver.plan);
}

fn driver_throttle_response_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return driver_throttle_response_enabled(driver.lifecycle);
}

fn throttle_h1_slot_count<D>(driver: D&, connections_max: i64) -> i64 {
    return if driver_throttle_response_enabled(driver) && connections_max > 0 {
        connections_max
    } else {
        0
    };
}

fn throttle_h2_slot_count<D>(driver: D&, h2_count: i64) -> i64 {
    return if driver_throttle_response_enabled(driver) && h2_count > 0 {
        h2_count
    } else {
        0
    };
}

fn driver_dos_detector_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_dos_detector_enabled<R>(driver: RoutePlan<R>&) -> bool {
    return plan_dos_detector_enabled(driver);
}

fn driver_dos_detector_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return plan_dos_detector_enabled(driver.plan);
}

fn driver_dos_detector_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return plan_dos_detector_enabled(driver.plan);
}

fn driver_dos_detector_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return driver_dos_detector_enabled(driver.lifecycle);
}

fn compute_plan_status_modules<R>(router: Router<R>&, compression_enabled: bool,
    redirects_enabled: bool, error_docs_enabled: bool, reproxy_enabled: bool,
    acl_enabled: bool) -> i64 {
        var bits = router.status_modules;
        if router.allow_connect {
            bits |= ROUTE_ALLOW_CONNECT_BIT;
        }
        if compression_enabled {
            bits |= ROUTE_COMPRESSION_ENABLED_BIT;
        }
        if redirects_enabled {
            bits |= ROUTE_REDIRECT_ENABLED_BIT;
        }
        if error_docs_enabled {
            bits |= ROUTE_ERROR_DOC_ENABLED_BIT;
        }
        if reproxy_enabled {
            bits |= ROUTE_REPROXY_ENABLED_BIT;
        }
        if acl_enabled {
            bits |= ROUTE_ACL_ENABLED_BIT;
        }
        return bits;
    }

fn plan_has_basic_auth(selections: const HeaderRewriteSelection[:], bytes: const u8[:]) -> bool {
    for sel in selections {
        if sel.basic_auth.count > 0 {
            return true;
        }
        for i in sel.acl.count {
            let rule_off = sel.acl.start + i * ACL_RULE_RECORD_BYTES;
            if acl_u8_to_action(bytes[rule_off + 4]) == AclAction.BasicAuth {
                return true;
            }
        }
    }
    return false;
}

fn plan_has_dos_detector(selections: const HeaderRewriteSelection[:], bytes: const u8[:]) -> bool {
    for sel in selections {
        if sel.dos_detector.count > 0 {
            return true;
        }
        for i in sel.acl.count {
            let rule_off = sel.acl.start + i * ACL_RULE_RECORD_BYTES;
            if acl_u8_to_action(bytes[rule_off + 4]) == AclAction.DosDetector {
                return true;
            }
        }
    }
    return false;
}

fn plan_dos_detector_bit(selections: const HeaderRewriteSelection[:], bytes: const u8[:]) -> i64 {
    return if plan_has_dos_detector(selections, bytes) {
        ROUTE_DOS_DETECTOR_ENABLED_BIT
    } else {
        0
    };
}

fn prepare<R>(router: Router<R>&) -> RoutePlan<R> {
    if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    }
    router.prepared = true;
    host_scope_root(router);
    prepare_prefix_scopes(router);
    prepare_header_rewrites(router);
    prepare_upstream_header_rewrites(router);
    let access = prepare_access_logs(router);
    sort_host_bindings(router);
    let redirects_enabled = validate_redirect_entries(router);
    let error_docs_enabled = validate_error_doc_entries(router);
    let reproxy_enabled = validate_reproxy_entries(router);
    let host_listeners = build_host_listeners(router);
    var enabled = false;
    var compression_enabled = false;
    for entry in router.response_policies {
        if entry.timing_declared && entry.server_timing != ServerTiming.Off {
            enabled = true;
        }
        if entry.compress_declared && entry.compression.enabled {
            compression_enabled = true;
        }
    }
    var acl_enabled = false;
    for sel in router.rewrite_selections {
        if sel.acl.count > 0 {
            acl_enabled = true;
            break;
        }
    }
    let plan_status_modules = compute_plan_status_modules(router, compression_enabled, redirects_enabled,
        error_docs_enabled, reproxy_enabled, acl_enabled)
        | plan_policy_bits(router.rewrite_selections, router.bytes);
    let plan = RoutePlan<R> {
        server_timing_enabled: enabled,
        entries: router.entries,
        segments: router.segments,
        bytes: router.bytes,
        limits: router.limits,
        issue: router.issue,
        response_policies: router.response_policies,
        early_fields: router.early_fields,
        rewrite_commands: router.rewrite_commands,
        rewrite_selections: router.rewrite_selections,
        upstream_rewrite_commands: router.upstream_rewrite_commands,
        upstream_rewrite_selections: router.upstream_rewrite_selections,
        rewrite_path_scopes: router.access_log_path_scopes,
        rewrite_route_scopes: router.access_log_route_scopes,
        prefix_actions: router.prefix_actions,
        prefix_index: router.prefix_index,
        access_log: access,
        status_modules: plan_status_modules,
        status_duration_stats: router.status_duration_stats,
        host_scopes: router.host_scopes[..router.host_scopes.len],
        host_bindings: router.host_bindings[..router.host_bindings.len],
        host_listeners: host_listeners,
    };
    for index in router.entries.len {
        router.entries[index].server_timing = selected_server_timing(plan,
            router.entries[index].scope, route_path(plan, index));
    }
    return plan;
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

fn host_scope_name<R>(plan: RoutePlan<R>, scope: i64) -> const u8[:] {
    if scope < 0 || scope >= plan.host_scopes.len {
        return "";
    }
    let named = plan.host_scopes[scope];
    return plan.bytes[named.name_start..named.name_start + named.name_bytes];
}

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

fn selected_host_name<R>(plan: RoutePlan<R>, sel: HostSelection) -> const u8[:] {
    if sel.status == HostSelectStatus.Unmatched || sel.scope < 0 {
        return "";
    }
    return host_scope_name(plan, sel.scope);
}

fn host_scope_route_count<R>(plan: RoutePlan<R>, scope: i64) -> i64 {
    if scope < 0 || scope >= plan.host_scopes.len {
        return 0;
    }
    return plan.host_scopes[scope].route_count;
}
