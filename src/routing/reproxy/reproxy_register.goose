namespace silly;

import src.policy.header_rewrite.header_rewrite_types;
import src.routing.reproxy.reproxy_types;
import src.routing.router.access_log_declaration;
import src.routing.types.route_types;

fn reproxy_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if router.current_access_path_scope < 0 || !literal_policy_prefix(router) {
        route_fail(router, RouteError.InvalidPolicy);
    }
    return router.issue.error == RouteError.None;
}

fn reproxy<R>(router: Router<R>&, enabled: bool = true) {
    if !reproxy_ready(router) {
        return;
    }
    access_log_scope_root(router);
    router.rewrite_declarations.push(HeaderRewriteDeclaration {
        command: HeaderRewriteCommand {
            operation: HeaderRewrite.Reproxy,
            name_start: if enabled {
                1
            } else {
                0
            },
            name_bytes: 0,
            value_start: 0,
            value_bytes: 0,
        },
        phase: HeaderRewritePhase.Final,
        scope: router.current_access_path_scope,
    });
}

fn reproxy<R>(router: Router<R>&, options: ReproxyOptions) {
    reproxy(router, options.enabled);
}

fn reproxy_remote_enabled<R>(router: Router<R>&, enabled: bool = true) {
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
        return;
    }
    if router.current_scope != 0 || router.prefix_bytes != 0 {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    if enabled {
        router.status_modules |= ROUTE_REMOTE_REPROXY_HANDLER_BIT;
    } else {
        router.status_modules &= ~ROUTE_REMOTE_REPROXY_HANDLER_BIT;
    }
}

fn max_delegations<R>(router: Router<R>&, limit: i64) {
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
        return;
    }
    if router.current_scope != 0 || router.prefix_bytes != 0 || !valid_max_delegations(limit) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    router.status_modules = encode_max_delegations(router.status_modules, limit);
}

fn prepare_reproxy_leaf<R>(router: Router<R>&, leaf: i64) -> bool {
    let parent = router.access_log_path_scopes[leaf].parent;
    assert(parent < leaf);
    var effective = if parent >= 0 {
        router.rewrite_selections[parent].reproxy
    } else {
        false
    };
    for declaration in router.rewrite_declarations {
        if declaration.scope == leaf && is_reproxy_op(declaration.command.operation) {
            effective = declaration.command.name_start != 0;
        }
    }
    return effective;
}

fn validate_reproxy_entries<R>(router: Router<R>&) -> bool {
    for selection in router.rewrite_selections {
        if selection.reproxy {
            return true;
        }
    }
    return false;
}
