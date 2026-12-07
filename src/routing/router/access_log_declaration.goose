namespace silly;

import src.observability.access_log.format;
import src.observability.access_log.types;
import src.routing.types.route_compile;
import src.routing.types.route_types;

fn access_log_scope_root<R>(router: Router<R>&) {
    if router.access_log_path_scopes.len == 0 {
        router.access_log_path_scopes.push(AccessLogPathScope {
                id: 0,
                parent: -1,
                host_scope: 0,
                prefix_start: 0,
                prefix_bytes: 0,
            });
    }
}

fn access_log_new_path_scope<R>(router: Router<R>&, parent: i64, scope: i64,
    prefix_start: i64, prefix_bytes: i64) -> i64 {
    access_log_scope_root(router);
    if router.access_log_path_scopes.len >= router.limits.access_log_scopes_max {
        router.access_scope_overflow = true;
        return -1;
    }
    let id = router.access_log_path_scopes.len;
    router.access_log_path_scopes.push(AccessLogPathScope {
            id: id,
            parent: parent,
            host_scope: scope,
            prefix_start: prefix_start,
            prefix_bytes: prefix_bytes,
        });
    return id;
}

fn access_log<R>(router: Router<R>&, path: u8[:]) {
    access_log(router, AccessLog {
            path: path
        });
}

fn access_declaration_failed<R>(router: Router<R>&, error: RouteError) {
    route_fail(router, error);
    router.issue.access_log_directive = router.access_logs.len;
}

fn valid_access_destination(path: const u8[:]) -> bool {
    if path.len == 0 || path.len >= 1024 {
        return false;
    }
    for byte in path {
        if byte == 0 {
            return false;
        }
    }
    return path != "|";
}

fn access_log<R>(router: Router<R>&, options: AccessLog) {
    if router.issue.error != RouteError.None {
        return;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
        return;
    }
    if router.access_logs.len >= router.limits.access_logs_max {
        access_declaration_failed(router, RouteError.PolicyLimit);
        return;
    }
    if !valid_access_destination(options.path) || router.current_access_path_scope < 0 {
        access_declaration_failed(router, RouteError.InvalidAccessLog);
        return;
    }
    let prefix = router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes];
    var segments: RouteSegment[>..] = [];
    if router.prefix_bytes != 0 {
        if compile_route_segments(segments, prefix, router.limits) != RouteError.None {
            access_declaration_failed(router, RouteError.InvalidAccessLog);
            return;
        }
        for segment in segments {
            if segment.kind != RouteSegmentKind.Literal {
                access_declaration_failed(router, RouteError.InvalidAccessLog);
                return;
            }
        }
    }
    let has_format = options.has_format || options.format.len != 0;
    let format = if has_format {
        options.format
    } else {
        ACCESS_LOG_COMBINED
    };
    if router.bytes.len > router.limits.storage_bytes_max
        || options.path.len > router.limits.storage_bytes_max - router.bytes.len
        || format.len > router.limits.storage_bytes_max - router.bytes.len - options.path.len {
        access_declaration_failed(router, RouteError.StorageLimit);
        return;
    }
    let path_start = router.bytes.len;
    router.bytes.append(options.path);
    let format_start = router.bytes.len;
    router.bytes.append(format);
    router.access_logs.push(AccessLogDeclaration {
            scope: router.current_scope,
            path_scope_id: router.current_access_path_scope,
            prefix_start: router.prefix_start,
            prefix_bytes: router.prefix_bytes,
            path_start: path_start,
            path_bytes: options.path.len,
            format_start: format_start,
            format_bytes: format.len,
            identity: router.access_logs.len,
            escape: options.escape,
        });
}
