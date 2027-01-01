namespace silly;

import src.policy.acl.acl_codec;
import src.policy.acl.acl_router;
import src.policy.acl.acl_types;
import src.policy.dos_detector.dos_codec;
import src.policy.dos_detector.dos_eval;
import src.policy.dos_detector.dos_types;
import src.policy.header_rewrite.header_rewrite_types;
import src.routing.router.access_log_declaration;
import src.routing.types.route_types;

fn push_dos_detector_decl<R>(router: Router<R>&, record_off: i64) {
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
            operation: HeaderRewrite.DosDetector,
            name_start: record_off,
            name_bytes: if record_off >= 0 {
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

fn dos_detector<R>(router: Router<R>&, cfg: DosDetectorConfig) {
    if router.issue.error != RouteError.None {
        return;
    }
    if dos_config_validate(cfg) != DosError.None {
        route_fail(router, RouteError.PolicyLimit);
        return;
    }
    let record_off = dos_pack_config(router.bytes, cfg);
    push_dos_detector_decl(router, record_off);
}

fn dos_detector_off<R>(router: Router<R>&) {
    push_dos_detector_decl(router, -1);
}

fn acl_dos_detector<R>(
    router: Router<R>&,
    cfg: DosDetectorConfig,
    predicates: const AclPredicateSpec[:] = EMPTY_ACL_PREDICATES
) {
    if router.issue.error != RouteError.None {
        return;
    }
    if dos_config_validate(cfg) != DosError.None {
        route_fail(router, RouteError.PolicyLimit);
        return;
    }
    let record_off = dos_pack_config(router.bytes, cfg);
    acl_rule(router, AclRuleSpec {
        action: AclAction.DosDetector,
        handler_id: record_off,
        predicates: predicates,
    });
}

fn prepare_dos_detector_leaf<R>(router: Router<R>&, leaf: i64) {
    var selected_off: i64 = -1;
    var found = false;
    var current = leaf;
    while current >= 0 && current < router.access_log_path_scopes.len && !found {
        var matched_in_scope = false;
        for declaration in router.rewrite_declarations {
            if declaration.scope == current && declaration.command.operation == HeaderRewrite.DosDetector {
                selected_off = declaration.command.name_start;
                matched_in_scope = true;
            }
        }
        found = matched_in_scope;
        current = router.access_log_path_scopes[current].parent;
    }
    if selected_off >= 0 {
        router.rewrite_selections[leaf].dos_detector = HeaderRewriteSpan {
            start: selected_off,
            count: 1,
        };
    } else {
        router.rewrite_selections[leaf].dos_detector = HeaderRewriteSpan {
            start: 0,
            count: 0,
        };
    }
}

fn dos_register_unique_record<R>(
    router: Router<R>&,
    unique_offs: i64[64]&,
    unique_count: i64&,
    total_slots: i64&,
    record_off: i64
) -> bool {
    if record_off < 0 {
        return true;
    }
    for i in unique_count {
        if unique_offs[i] == record_off {
            return true;
        }
    }
    if unique_count >= DOS_DECLS_MAX {
        route_fail(router, RouteError.PolicyLimit);
        return false;
    }
    let cache_size = dos_packed_cache_size(router.bytes, record_off);
    if total_slots + cache_size > DOS_WORKER_SLOTS_MAX {
        route_fail(router, RouteError.PolicyLimit);
        return false;
    }
    unique_offs[unique_count] = record_off;
    dos_patch_i32_le(router.bytes, record_off, unique_count as i32);
    unique_count += 1;
    total_slots += cache_size;
    return true;
}

fn prepare_dos_detector_selections<R>(router: Router<R>&) {
    for leaf in router.access_log_path_scopes.len {
        prepare_dos_detector_leaf(router, leaf);
    }
    var unique_offs: i64[64] = [0; 64];
    var unique_count: i64 = 0;
    var total_slots: i64 = 0;
    for leaf in router.access_log_path_scopes.len {
        let sel = router.rewrite_selections[leaf].dos_detector;
        if sel.count > 0 {
            if !dos_register_unique_record(router, unique_offs, unique_count, total_slots, sel.start) {
                return;
            }
        }
    }
    for declaration in router.rewrite_declarations {
        if declaration.command.operation == HeaderRewrite.AclRule {
            let rule_off = declaration.command.name_start;
            if rule_off >= 0 && rule_off + 13 <= router.bytes.len {
                if acl_u8_to_action(router.bytes[rule_off + 4]) == AclAction.DosDetector {
                    let record_off = acl_read_i32_le(router.bytes, rule_off + 9) as i64;
                    if !dos_register_unique_record(router, unique_offs, unique_count, total_slots, record_off) {
                        return;
                    }
                }
            }
        }
    }
}
