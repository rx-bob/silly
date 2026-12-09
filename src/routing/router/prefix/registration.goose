namespace silly;

import src.routing.router.router;
import src.routing.types.route_compile;
import src.routing.types.route_prefix;
import src.routing.types.route_types;

const EMPTY_PREFIX_SEGMENTS: RouteSegment[0] = [];

fn prefix<R>(router: Router<R>&, path: u8[:], actions: R[:], options: RouteOptions = RouteOptions {
    }) {
    if !prefix_ready(router, path, actions, options) {
        return;
    }
    var scratch = PrefixPathScratch {
    };
    let path_error = prefix_canonical_path(router, path, scratch);
    if path_error != RouteError.None {
        route_fail(router, path_error);
        return;
    }
    let canonical = scratch.normalized;
    let conflicting = prefix_conflict(router, canonical);
    if conflicting >= 0 {
        route_fail(router, RouteError.DuplicatePrefix, conflicting);
        return;
    }
    prefix_retain(router, canonical, actions, options);
}

fn prefix_ready<R>(router: Router<R>&, path: u8[:], actions: R[:], options: RouteOptions) -> bool {
    if (path.len == 0 && router.prefix_bytes == 0)
        || (path.len > 0 && (path[0] != '/' || !route_prefix_literal(path))) {
        route_fail(router, RouteError.InvalidPath);
        return false;
    }
    if router.prefix_bytes > 0 {
        let mount = router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes];
        if !route_prefix_literal(mount) {
            route_fail(router, RouteError.InvalidPath);
            return false;
        }
    }
    if actions.len == 0 {
        route_fail(router, RouteError.EmptyPrefixChain);
        return false;
    }
    if !route_registration_ready(router, "", path, options) {
        return false;
    }
    if router.prefix_actions.len > router.limits.prefix_actions_max
        || actions.len > router.limits.prefix_actions_max - router.prefix_actions.len {
        route_fail(router, RouteError.PrefixActionLimit);
        return false;
    }
    if actions.len > router.limits.prefix_chain_actions_max {
        route_fail(router, RouteError.PrefixChainLimit);
        return false;
    }
    return router.issue.error == RouteError.None;
}

fn prefix_canonical_path<R>(router: Router<R>&, path: u8[:], scratch: PrefixPathScratch&) -> RouteError {
    scratch.joined.append(router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes]);
    scratch.joined.append(path);
    let path_error = normalize_prefix_path(scratch.joined, router.limits.path_bytes_max, true, scratch);
    if path_error == PrefixPathError.None {
        var slashes: i64 = 0;
        for byte in scratch.normalized {
            if byte == '/' {
                slashes += 1;
            }
        }
        if scratch.normalized.len == 1 {
            slashes = 0;
        }
        if slashes > router.limits.segments_max {
            return RouteError.SegmentLimit;
        }
        return RouteError.None;
    }
    return if path_error == PrefixPathError.Limit {
        RouteError.PathLimit
    } else {
        RouteError.InvalidPath
    };
}

fn prefix_conflict<R>(router: Router<R>&, canonical: u8[:]) -> i64 {
    for index in router.entries.len {
        let entry = router.entries[index];
        if entry.is_prefix && entry.scope == router.current_scope
            && router.bytes[entry.path_start..entry.path_start + entry.path_bytes] == canonical {
            return index;
        }
    }
    return -1;
}

fn prefix_retain<R>(router: Router<R>&, canonical: u8[:], actions: R[:], options: RouteOptions) {
    let action_start = router.prefix_actions.len;
    let route_id = router.entries.len;
    let resolved = RouteOptions {
        execution: inherited_execution(router.current_execution, options.execution),
        body: options.body,
        body_bytes_max: options.body_bytes_max,
    };
    retain_route(router, "", canonical, actions[0], resolved, EMPTY_PREFIX_SEGMENTS);
    if router.issue.error != RouteError.None {
        return;
    }
    router.prefix_actions.append(actions);
    router.prefix_index.push(route_id);
    router.entries[route_id].is_prefix = true;
    router.entries[route_id].prefix_action_start = action_start;
    router.entries[route_id].prefix_action_count = actions.len;
}
