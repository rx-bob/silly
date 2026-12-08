namespace silly;

import std;

import src.routing.router.access_log_declaration;
import src.routing.types.route_compile;
import src.routing.types.route_types;

fn add<R>(router: Router<R>&, method: u8[:], path: u8[:], action: R, options: RouteOptions) {
    if !route_registration_ready(router, method, path, options) {
        return;
    }
    var joined: u8[>..] = [];
    joined.append(router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes]);
    joined.append(path);
    if joined.len == 0 {
        joined.append("/");
    }
    var segments: RouteSegment[>..] = [];
    let error = compile_route_segments(segments, joined, router.limits);
    if error != RouteError.None {
        route_fail(router, error);
        return;
    }
    conflicting_route(router, method, joined, segments);
    if router.issue.error == RouteError.None {
        var resolved = options;
        resolved.execution = inherited_execution(router.current_execution, options.execution);
        retain_route(router, method, joined, action, resolved, segments);
    }
}

fn add<R>(router: Router<R>&, method: u8[:], path: u8[:], action: R) {
    add(router, method, path, action, RouteOptions {
        });
}

fn route_registration_ready<R>(router: Router<R>&, method: u8[:], path: u8[:], options: RouteOptions) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if method.len > router.limits.method_bytes_max || (method.len != 0 && !valid_header_name(method)) {
        route_fail(router, RouteError.InvalidMethod);
    } else if options.body_bytes_max < - 1
        || (options.body == BodyMode.Streamed
        && inherited_execution(router.current_execution, options.execution) != ExecutionClass.Inline)
        || !valid_execution_class(inherited_execution(router.current_execution, options.execution))
        || inherited_execution(router.current_execution, options.execution) == ExecutionClass.Inherit {
        route_fail(router, RouteError.UnsupportedOptions);
    } else if router.entries.len >= router.limits.routes_max {
        route_fail(router, RouteError.RouteLimit);
    } else if router.prefix_bytes > router.limits.path_bytes_max
        || path.len > router.limits.path_bytes_max - router.prefix_bytes {
        route_fail(router, RouteError.PathLimit);
    } else if path.len != 0 && path[0] != '/' {
        route_fail(router, RouteError.InvalidPath);
    }
    return router.issue.error == RouteError.None;
}

fn retain_route<R>(router: Router<R>&, method: u8[:], path: u8[:], action: R,
    options: RouteOptions, segments: RouteSegment[:]) {
    if router.bytes.len > router.limits.storage_bytes_max
        || method.len > router.limits.storage_bytes_max - router.bytes.len
        || path.len > router.limits.storage_bytes_max - router.bytes.len - method.len {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    if router.segments.len > router.limits.compiled_segments_max
        || segments.len > router.limits.compiled_segments_max - router.segments.len {
        route_fail(router, RouteError.SegmentLimit);
        return;
    }
    let method_start = router.bytes.len;
    router.bytes.append(method);
    let path_start = router.bytes.len;
    router.bytes.append(path);
    let segment_start = router.segments.len;
    var captures: i64 = 0;
    for segment in segments {
        if segment.kind != RouteSegmentKind.Literal {
            captures += 1;
        }
        router.segments.push(RouteSegment {
                kind: segment.kind,
                start: path_start + segment.start,
                bytes: segment.bytes,
            });
    }

    let route_id = router.entries.len;
    host_scope_root(router);
    let scope = router.current_scope;
    router.entries.push(RouteEntry<R> {
            method_start: method_start,
            method_bytes: method.len,
            path_start: path_start,
            path_bytes: path.len,
            segment_start: segment_start,
            segment_count: segments.len,
            captures: captures,
            action: action,
            options: options,
            policy: router.policy,
            response_policy: router.current_response_policy,
            scope: router.current_scope,
            scope_next: -1,
        });
    router.access_log_route_scopes.push(router.current_access_path_scope);
    let previous = router.host_scopes[scope].last_route;
    if previous >= 0 {
        router.entries[previous].scope_next = route_id;
    } else {
        router.host_scopes[scope].first_route = route_id;
    }
    router.host_scopes[scope].last_route = route_id;
    router.host_scopes[scope].route_count += 1;
}

fn host_scope_root<R>(router: Router<R>&) -> i64 {
    if router.host_scopes.len == 0 {
        router.host_scopes.push(HostScope {
            });
    }
    return router.host_scopes.len - 1;
}

fn scope<R, F>(router: Router<R>&, prefix: u8[:]) {
    if !route_registration_ready(router, "", prefix, RouteOptions {
        }) {
        return;
    }
    var joined: u8[>..] = [];
    joined.append(router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes]);
    joined.append(prefix);
    var segments: RouteSegment[>..] = [];
    let error = compile_route_segments(segments, joined, router.limits);
    if error != RouteError.None {
        route_fail(router, error);
        return;
    }
    for segment in segments {
        if segment.kind == RouteSegmentKind.CatchAll {
            route_fail(router, RouteError.WildcardPlacement);
        }
    }
    if router.bytes.len > router.limits.storage_bytes_max
        || joined.len > router.limits.storage_bytes_max - router.bytes.len {
        route_fail(router, RouteError.StorageLimit);
    }
    if router.issue.error == RouteError.None {
        let previous_start = router.prefix_start;
        let previous_bytes = router.prefix_bytes;
        let previous_policy = router.policy;
        let previous_response_policy = router.current_response_policy;
        let previous_execution = router.current_execution;
        router.prefix_start = router.bytes.len;
        router.prefix_bytes = joined.len;
        let previous_path_scope = router.current_access_path_scope;
        router.bytes.append(joined);
        router.current_access_path_scope = access_log_new_path_scope(
            router, previous_path_scope, router.current_scope, router.prefix_start, router.prefix_bytes);
        F(router);
        router.current_access_path_scope = previous_path_scope;
        router.prefix_start = previous_start;
        router.prefix_bytes = previous_bytes;
        router.policy = previous_policy;
        router.current_response_policy = previous_response_policy;
        router.current_execution = previous_execution;
    }
}

fn retain_host_bytes<R>(router: Router<R>&, name: u8[:]) -> i64 {
    if name.len > router.limits.host_bytes_max {
        route_fail(router, RouteError.InvalidHost);
        return -1;
    }
    if router.bytes.len > router.limits.storage_bytes_max
        || name.len > router.limits.storage_bytes_max - router.bytes.len {
        route_fail(router, RouteError.StorageLimit);
        return -1;
    }
    let start = router.bytes.len;
    router.bytes.append(name);
    return start;
}

fn host_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    }
    return router.issue.error == RouteError.None;
}

fn find_host_scope<R>(router: Router<R>&, scope_name: u8[:]) -> i64 {
    if scope_name.len == 0 {
        return 0;
    }
    for index in 1..router.host_scopes.len {
        let named = router.host_scopes[index];
        if router.bytes[named.name_start..named.name_start + named.name_bytes] == scope_name {
            return index;
        }
    }
    return -1;
}

fn host<R, F>(router: Router<R>&, name: u8[:]) {
    if !host_ready(router) {
        return;
    }
    if !valid_host_name(name) {
        route_fail(router, RouteError.InvalidHost);
        return;
    }
    host_scope_root(router);

    if router.host_scopes.len - 1 >= router.limits.host_scopes_max {
        route_fail(router, RouteError.HostScopeLimit);
        return;
    }
    let name_start = retain_host_bytes(router, name);
    if router.issue.error != RouteError.None {
        return;
    }
    let previous_start = router.prefix_start;
    let previous_bytes = router.prefix_bytes;
    let previous_policy = router.policy;
    let previous_response_policy = router.current_response_policy;
    let previous_execution = router.current_execution;
    let previous_scope = router.current_scope;
    let previous_path_scope = router.current_access_path_scope;
    router.host_scopes.push(HostScope {
            name_start: name_start,
            name_bytes: name.len,
        });
    router.current_scope = router.host_scopes.len - 1;
    router.current_access_path_scope = access_log_new_path_scope(router, 0,
        router.current_scope, router.prefix_start, 0);
    F(router);
    router.current_access_path_scope = previous_path_scope;
    router.current_scope = previous_scope;
    router.prefix_start = previous_start;
    router.prefix_bytes = previous_bytes;
    router.policy = previous_policy;
    router.current_response_policy = previous_response_policy;
    router.current_execution = previous_execution;
}

fn listener<R, F>(router: Router<R>&, listener_id: i64) {
    if !host_ready(router) {
        return;
    }
    if listener_id < 0 || listener_id >= HOST_LISTENERS_MAX {
        route_fail(router, RouteError.InvalidListener);
        return;
    }
    host_scope_root(router);
    let previous_listener = router.current_listener;
    router.current_listener = listener_id;
    F(router);
    router.current_listener = previous_listener;
}

fn bind_host_scope<R>(router: Router<R>&, listener_id: i64, scope: i64, pattern: u8[:]) {
    if !host_ready(router) {
        return;
    }
    if listener_id < 0 || listener_id >= HOST_LISTENERS_MAX {
        route_fail(router, RouteError.InvalidListener);
        return;
    }
    if router.host_bindings.len >= router.limits.host_bindings_max {
        route_fail(router, RouteError.HostBindingLimit);
        return;
    }
    var norm_buf: u8[255] = [0; 255];
    let parsed = parse_host_binding(pattern, norm_buf);
    if !parsed.valid || parsed.key_len > router.limits.host_bytes_max {
        route_fail(router, RouteError.InvalidHost);
        return;
    }
    let kind = if parsed.wildcard {
        HostPatternKind.Wildcard
    } else {
        HostPatternKind.Exact
    };
    let norm = norm_buf[..parsed.key_len];
    host_scope_root(router);
    for binding in router.host_bindings {
        if binding.listener_id == listener_id && binding.kind == kind && binding.port == parsed.port
            && router.bytes[binding.key_start..binding.key_start + binding.key_bytes] == norm {
            route_fail(router, RouteError.DuplicateHost);
            return;
        }
    }
    let key_start = retain_host_bytes(router, norm);
    if router.issue.error != RouteError.None {
        return;
    }
    router.host_bindings.push(HostBinding {
            listener_id: listener_id,
            kind: kind,
            key_start: key_start,
            key_bytes: parsed.key_len,
            label_count: parsed.label_count,
            port: parsed.port,
            scope: scope,
        });
}

fn alias<R>(router: Router<R>&, name: u8[:]) {
    bind_host_scope(router, router.current_listener, router.current_scope, name);
}

fn bind_host<R>(router: Router<R>&, listener_id: i64, scope_name: u8[:], pattern: u8[:]) {
    if !host_ready(router) {
        return;
    }
    host_scope_root(router);
    let scope = find_host_scope(router, scope_name);
    if scope < 0 {
        route_fail(router, RouteError.UnknownHost);
        return;
    }
    bind_host_scope(router, listener_id, scope, pattern);
}

fn bind_host<R>(router: Router<R>&, scope_name: u8[:], pattern: u8[:]) {
    bind_host(router, router.current_listener, scope_name, pattern);
}

fn apply_host_declarations<R>(router: Router<R>&, declarations: const HostDeclaration[:]) {
    for declaration in declarations {
        bind_host(router, declaration.listener_id, declaration.scope, declaration.authority);
        if router.issue.error != RouteError.None {
            return;
        }
    }
}

fn set_listener_default<R>(router: Router<R>&, listener_id: i64, scope: i64) {
    if !host_ready(router) {
        return;
    }
    if listener_id < 0 || listener_id >= HOST_LISTENERS_MAX {
        route_fail(router, RouteError.InvalidListener);
        return;
    }
    if router.listener_defaults[listener_id] >= 0 {
        route_fail(router, RouteError.MultipleDefaults);
        return;
    }
    router.listener_defaults[listener_id] = scope;
}

fn default_host<R>(router: Router<R>&) {
    if !host_ready(router) {
        return;
    }
    host_scope_root(router);
    set_listener_default(router, router.current_listener, router.current_scope);
}

fn default_host<R>(router: Router<R>&, scope_name: u8[:]) {
    bind_default_host(router, router.current_listener, scope_name);
}

fn bind_default_host<R>(router: Router<R>&, listener_id: i64, scope_name: u8[:]) {
    if !host_ready(router) {
        return;
    }
    host_scope_root(router);
    let scope = find_host_scope(router, scope_name);
    if scope < 0 {
        route_fail(router, RouteError.UnknownHost);
        return;
    }
    set_listener_default(router, listener_id, scope);
}

fn get<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "GET", path, action, options);
}

fn get<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "GET", path, action, RouteOptions {
        });
}

fn post<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "POST", path, action, options);
}

fn post<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "POST", path, action, RouteOptions {
        });
}

fn put<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "PUT", path, action, options);
}

fn put<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "PUT", path, action, RouteOptions {
        });
}

fn patch<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "PATCH", path, action, options);
}

fn patch<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "PATCH", path, action, RouteOptions {
        });
}

fn delete<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "DELETE", path, action, options);
}

fn delete<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "DELETE", path, action, RouteOptions {
        });
}

fn head<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "HEAD", path, action, options);
}

fn head<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "HEAD", path, action, RouteOptions {
        });
}

fn options<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "OPTIONS", path, action, options);
}

fn options<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "OPTIONS", path, action, RouteOptions {
        });
}

fn any<R>(router: Router<R>&, path: u8[:], action: R, options: RouteOptions) {
    add(router, "", path, action, options);
}

fn any<R>(router: Router<R>&, path: u8[:], action: R) {
    add(router, "", path, action, RouteOptions {
        });
}

fn execution<R>(router: Router<R>&, policy: ExecutionClass) {
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_execution_class(policy) || policy == ExecutionClass.Inherit {
        route_fail(router, RouteError.UnsupportedOptions);
    } else {
        router.current_execution = policy;
    }
}

// Attach early-only fields to the most recently registered route.
fn configure_early_hints<R>(router: Router<R>&, fields: HeaderView[:]) {
    if router.issue.error != RouteError.None {
        return;
    }
    if router.prepared || router.entries.len == 0 || router.entries[router.entries.len - 1].early_count != 0
        || fields.len > 128 || !informational_valid(fields) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var bytes = 0;
    for field in fields {
        if field.name.len > INFORMATIONAL_BYTES_MAX - bytes
            || field.value.len > INFORMATIONAL_BYTES_MAX - bytes - field.name.len {
            route_fail(router, RouteError.StorageLimit);
            return;
        }
        bytes += field.name.len + field.value.len;
    }
    if bytes > router.limits.storage_bytes_max - router.bytes.len {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    let route .= router.entries[router.entries.len - 1];
    route.early_start = router.early_fields.len;
    route.early_count = fields.len;
    for field in fields {
        let offset = router.bytes.len;
        router.bytes.append(field.name);
        router.bytes.append(field.value);
        router.early_fields.push(HeaderField {
            name_start: offset, name_bytes: field.name.len,
            value_start: offset + field.name.len, value_bytes: field.value.len
        });
    }
}
