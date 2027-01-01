namespace silly;

import src.policy.acl.acl_router;
import src.policy.acl.acl_types;
import src.policy.basic_auth.basic_auth_codec;
import src.policy.basic_auth.basic_auth_eval;
import src.policy.basic_auth.basic_auth_types;
import src.policy.basic_auth.htpasswd_parse;
import src.policy.dos_detector.dos_router;
import src.policy.header_rewrite.header_rewrite_types;
import src.response.informational;
import src.routing.router.access_log_declaration;
import src.routing.types.route_match;
import src.routing.types.route_plan;
import src.routing.types.route_types;

fn push_basic_auth_decl<R>(router: Router<R>&, auth_off: i64) {
    if router.issue.error != RouteError.None {
        return;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
        return;
    }
    access_log_scope_root(router);
    router.rewrite_declarations.push(HeaderRewriteDeclaration {
        command: HeaderRewriteCommand {
            operation: HeaderRewrite.BasicAuth,
            name_start: auth_off,
            name_bytes: if auth_off >= 0 {
                1
            } else {
                0
            },
            value_start: 0,
            value_bytes: 0,
        },
        phase: HeaderRewritePhase.All,
        scope: router.current_access_path_scope,
    });
}

fn basic_auth_store<R>(router: Router<R>&, realm: const u8[:], store: CompiledHtpasswd&) {
    if router.issue.error != RouteError.None {
        return;
    }
    if !valid_basic_auth_realm(realm) || store.error != BasicAuthError.None {
        route_fail(router, RouteError.PolicyLimit);
        return;
    }
    let auth_off = basic_auth_pack(router.bytes, store, realm);
    push_basic_auth_decl(router, auth_off);
}

fn basic_auth<R>(router: Router<R>&, realm: const u8[:], htpasswd_text: const u8[:]) {
    var compiled = parse_htpasswd_bytes(htpasswd_text);
    basic_auth_store(router, realm, compiled);
}

fn basic_auth_file<R>(router: Router<R>&, realm: const u8[:], path: const u8[:]) {
    var compiled = load_htpasswd_file(path);
    basic_auth_store(router, realm, compiled);
}

fn basic_auth_off<R>(router: Router<R>&) {
    push_basic_auth_decl(router, -1);
}

fn acl_basic_auth_store<R>(router: Router<R>&, realm: const u8[:], store: CompiledHtpasswd&) {
    if router.issue.error != RouteError.None {
        return;
    }
    if !valid_basic_auth_realm(realm) || store.error != BasicAuthError.None {
        route_fail(router, RouteError.PolicyLimit);
        return;
    }
    let auth_off = basic_auth_pack(router.bytes, store, realm);
    acl_rule(router, AclRuleSpec {
        action: AclAction.BasicAuth,
        handler_id: auth_off,
    });
}

fn acl_basic_auth<R>(router: Router<R>&, realm: const u8[:], htpasswd_text: const u8[:]) {
    var compiled = parse_htpasswd_bytes(htpasswd_text);
    acl_basic_auth_store(router, realm, compiled);
}

fn acl_basic_auth_file<R>(router: Router<R>&, realm: const u8[:], path: const u8[:]) {
    var compiled = load_htpasswd_file(path);
    acl_basic_auth_store(router, realm, compiled);
}

fn prepare_basic_auth_leaf<R>(router: Router<R>&, leaf: i64) {
    var selected_off: i64 = -1;
    var found = false;
    var current = leaf;
    while current >= 0 && current < router.access_log_path_scopes.len && !found {
        var matched_in_scope = false;
        for declaration in router.rewrite_declarations {
            if declaration.scope == current && declaration.command.operation == HeaderRewrite.BasicAuth {
                selected_off = declaration.command.name_start;
                matched_in_scope = true;
            }
        }
        found = matched_in_scope;
        current = router.access_log_path_scopes[current].parent;
    }
    if selected_off >= 0 {
        router.rewrite_selections[leaf].basic_auth = HeaderRewriteSpan {
            start: selected_off,
            count: 1,
        };
    } else {
        router.rewrite_selections[leaf].basic_auth = HeaderRewriteSpan {
            start: 0,
            count: 0,
        };
    }
}

fn acl_dispatch_basic_auth<A, S, C>(
    routed: Context<A, S> & ,
    bytes: const u8[:],
    auth_off: i64
) -> bool {
    let dec = basic_auth_eval_packed(routed.request, bytes, auth_off);
    if dec.outcome == BasicAuthOutcome.Allow {
        set_authenticated_user(routed, dec.username[..], "Basic");
        return false;
    }
    write_basic_auth_response(routed, dec, basic_auth_packed_realm(bytes, auth_off));
    C(routed.app, HandlerOutcome.Prepared);
    return true;
}

fn acl_dispatch_builtin_policy<A, S, C>(
    routed: Context<A, S> & ,
    bytes: const u8[:],
    rule_off: i64,
    action: AclAction
) -> bool {
    if action == AclAction.BasicAuth {
        let auth_off = acl_read_i32_le(bytes, rule_off + 9) as i64;
        return acl_dispatch_basic_auth(routed, bytes, auth_off, C);
    }
    if action == AclAction.DosDetector {
        return acl_dispatch_dos_detector(routed, bytes, rule_off, C);
    }
    return false;
}

fn maybe_dispatch_plan_basic_auth<R, A, S, H, C>(
    plan: RoutePlan<R>&,
    routed: Context<A, S> & ,
    entry: RouteEntry<R>,
    selected: RouteMatch,
    offer: InformationalOffer?
) -> bool {
    if !plan_basic_auth_enabled(plan) {
        return false;
    }
    if offer && (offer.skip_auth || offer.skip_acl) {
        return false;
    }
    let leaf = header_rewrite_leaf(plan, entry.scope, selected.route_id, routed.request.target);
    if leaf >= 0 && leaf < plan.rewrite_selections.len {
        let sel = plan.rewrite_selections[leaf];
        if sel.basic_auth.count > 0 {
            let auth_off = sel.basic_auth.start;
            let dec = basic_auth_eval_packed(routed.request, plan.bytes, auth_off);
            if dec.outcome == BasicAuthOutcome.Allow {
                set_authenticated_user(routed, dec.username[..], "Basic");
                return false;
            }
            write_basic_auth_response(routed, dec, basic_auth_packed_realm(plan.bytes, auth_off));
            C(routed.app, HandlerOutcome.Prepared);
            return true;
        }
    }
    return false;
}
