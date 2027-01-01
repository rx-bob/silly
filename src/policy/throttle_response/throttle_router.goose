namespace silly;

import .throttle_types;
import src.policy.header_rewrite.header_rewrite_types;
import src.routing.router.access_log_declaration;
import src.routing.types.route_types;

fn throttle_response_ready<R>(router: Router<R>&) -> bool {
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

fn throttle_response_router<R>(router: Router<R>&, enabled: bool = true) {
    if !throttle_response_ready(router) {
        return;
    }
    access_log_scope_root(router);
    router.rewrite_declarations.push(HeaderRewriteDeclaration {
        command: HeaderRewriteCommand {
            operation: HeaderRewrite.ThrottleResponse,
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

fn throttle_response_off_router<R>(router: Router<R>&) {
    throttle_response_router(router, false);
}

fn prepare_throttle_response_selections<R>(router: Router<R>&) {
    for leaf in router.access_log_path_scopes.len {
        let parent = router.access_log_path_scopes[leaf].parent;
        assert(parent < leaf);
        var effective = if parent >= 0 {
            router.rewrite_selections[parent].throttle_response
        } else {
            false
        };
        for declaration in router.rewrite_declarations {
            if declaration.scope == leaf && declaration.command.operation == HeaderRewrite.ThrottleResponse {
                effective = declaration.command.name_start != 0;
            }
        }
        router.rewrite_selections[leaf].throttle_response = effective;
    }
}

fn plan_has_throttle_response(selections: const HeaderRewriteSelection[:]) -> bool {
    for selection in selections {
        if selection.throttle_response {
            return true;
        }
    }
    return false;
}

fn plan_throttle_response_bit(selections: const HeaderRewriteSelection[:]) -> i64 {
    return if plan_has_throttle_response(selections) {
        ROUTE_THROTTLE_RESPONSE_ENABLED_BIT
    } else {
        0
    };
}

fn throttle_response_leaf_enabled(plan_view: HeaderRewritePlanView, leaf: i64) -> bool {
    if leaf < 0 || leaf >= plan_view.selections.len {
        return false;
    }
    return plan_view.selections[leaf].throttle_response;
}
