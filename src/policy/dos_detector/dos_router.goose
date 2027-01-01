namespace silly;

import src.policy.acl.acl_codec;
import src.policy.acl.acl_router;
import src.policy.acl.acl_types;
import src.policy.basic_auth.basic_auth_router;
import src.policy.dos_detector.dos_codec;
import src.policy.dos_detector.dos_eval;
import src.policy.dos_detector.dos_table;
import src.policy.dos_detector.dos_types;
import src.policy.header_rewrite.header_rewrite_types;
import src.response.informational;
import src.routing.router.access_log_declaration;
import src.routing.types.route_plan;
import src.routing.types.route_types;
import src.runtime.lifecycle.lifecycle_types;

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

fn dos_detector_router<R>(router: Router<R>&, cfg: DosDetectorConfig) {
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

fn dos_detector_off_router<R>(router: Router<R>&) {
    push_dos_detector_decl(router, -1);
}

fn acl_dos_detector_router<R>(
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

fn plan_dos_detector_storage<R>(plan: RoutePlan<R>&) -> DosStorageDemand {
    if !plan_dos_detector_enabled(plan) {
        return DosStorageDemand {
            slots: 0,
            bytes: 0,
        };
    }
    var max_table_id: i64 = -1;
    var total_slots: i64 = 0;
    var seen: bool[64] = [false; 64];
    for leaf in plan.rewrite_selections.len {
        let sel = plan.rewrite_selections[leaf].dos_detector;
        if sel.count > 0 && sel.start >= 0 {
            let tid = dos_packed_table_id(plan.bytes, sel.start);
            if tid >= 0 && tid < DOS_DECLS_MAX && !seen[tid] {
                seen[tid] = true;
                total_slots += dos_packed_cache_size(plan.bytes, sel.start);
                if tid > max_table_id {
                    max_table_id = tid;
                }
            }
        }
        let acl_sel = plan.rewrite_selections[leaf].acl;
        for i in acl_sel.count {
            let rule_off = acl_sel.start + i * ACL_RULE_RECORD_BYTES;
            if rule_off >= 0 && rule_off + 13 <= plan.bytes.len {
                if acl_u8_to_action(plan.bytes[rule_off + 4]) == AclAction.DosDetector {
                    let record_off = acl_read_i32_le(plan.bytes, rule_off + 9) as i64;
                    if record_off >= 0 {
                        let tid = dos_packed_table_id(plan.bytes, record_off);
                        if tid >= 0 && tid < DOS_DECLS_MAX && !seen[tid] {
                            seen[tid] = true;
                            total_slots += dos_packed_cache_size(plan.bytes, record_off);
                            if tid > max_table_id {
                                max_table_id = tid;
                            }
                        }
                    }
                }
            }
        }
    }
    return DosStorageDemand {
        slots: total_slots,
        bytes: if max_table_id >= 0 {
            max_table_id + 1
        } else {
            0
        },
    };
}

fn driver_dos_detector_storage(driver: NoState&) -> DosStorageDemand {
    return DosStorageDemand {
        slots: 0,
        bytes: 0,
    };
}

fn driver_dos_detector_storage<R>(driver: RoutePlan<R>&) -> DosStorageDemand {
    return plan_dos_detector_storage(driver);
}

fn driver_dos_detector_storage<R, A>(driver: RouteDriver<R, A> & ) -> DosStorageDemand {
    return plan_dos_detector_storage(driver.plan);
}

fn driver_dos_detector_storage<R, A>(driver: LifecycleDriver<R, A> & ) -> DosStorageDemand {
    return plan_dos_detector_storage(driver.plan);
}

fn driver_dos_detector_storage<R, A, S>(driver: StreamDriver<R, A, S> & ) -> DosStorageDemand {
    return plan_dos_detector_storage(driver.lifecycle.plan);
}

fn init_dos_table_entry(
    bytes: const u8[:],
    record_off: i64,
    dos_tables: DosTableMeta[:],
    seed: u64
) {
    if record_off < 0 {
        return;
    }
    let tid = dos_packed_table_id(bytes, record_off);
    if tid < 0 || tid >= dos_tables.len {
        return;
    }
    let cache_size = dos_packed_cache_size(bytes, record_off);
    var num_sets = (cache_size + DOS_SET_WAYS - 1) / DOS_SET_WAYS;
    if num_sets <= 0 {
        num_sets = 1;
    }
    dos_tables[tid] = DosTableMeta {
        num_sets: num_sets,
        ways: DOS_SET_WAYS,
        total_slots: cache_size,
        seed: seed + (tid as u64),
    };
}

fn init_dos_worker_tables_for_plan<R>(
    plan: RoutePlan<R>&,
    dos_tables: DosTableMeta[:],
    dos_slots: DosSlot[:],
    seed: u64
) {
    if !plan_dos_detector_enabled(plan) {
        return;
    }
    for leaf in plan.rewrite_selections.len {
        let sel = plan.rewrite_selections[leaf].dos_detector;
        if sel.count > 0 && sel.start >= 0 {
            init_dos_table_entry(plan.bytes, sel.start, dos_tables, seed);
        }
        let acl_sel = plan.rewrite_selections[leaf].acl;
        for i in acl_sel.count {
            let rule_off = acl_sel.start + i * ACL_RULE_RECORD_BYTES;
            if rule_off >= 0 && rule_off + 13 <= plan.bytes.len {
                if acl_u8_to_action(plan.bytes[rule_off + 4]) == AclAction.DosDetector {
                    let record_off = acl_read_i32_le(plan.bytes, rule_off + 9) as i64;
                    init_dos_table_entry(plan.bytes, record_off, dos_tables, seed);
                }
            }
        }
    }
}

fn init_dos_worker_tables(
    driver: NoState&,
    dos_tables: DosTableMeta[:],
    dos_slots: DosSlot[:],
    seed: u64
) {
}

fn init_dos_worker_tables<R>(
    driver: RoutePlan<R>&,
    dos_tables: DosTableMeta[:],
    dos_slots: DosSlot[:],
    seed: u64
) {
    init_dos_worker_tables_for_plan(driver, dos_tables, dos_slots, seed);
}

fn init_dos_worker_tables<R, A>(
    driver: RouteDriver<R, A> & ,
    dos_tables: DosTableMeta[:],
    dos_slots: DosSlot[:],
    seed: u64
) {
    init_dos_worker_tables_for_plan(driver.plan, dos_tables, dos_slots, seed);
}

fn init_dos_worker_tables<R, A>(
    driver: LifecycleDriver<R, A> & ,
    dos_tables: DosTableMeta[:],
    dos_slots: DosSlot[:],
    seed: u64
) {
    init_dos_worker_tables_for_plan(driver.plan, dos_tables, dos_slots, seed);
}

fn init_dos_worker_tables<R, A, S>(
    driver: StreamDriver<R, A, S> & ,
    dos_tables: DosTableMeta[:],
    dos_slots: DosSlot[:],
    seed: u64
) {
    init_dos_worker_tables_for_plan(driver.lifecycle.plan, dos_tables, dos_slots, seed);
}

fn dos_worker_state_for_plan<R>(
    plan: RoutePlan<R>&,
    seed: u64,
    tables: DosTableMeta[:],
    slots: DosSlot[:]
) -> DosWorkerState {
    init_dos_worker_tables_for_plan(plan, tables, slots, seed);
    return DosWorkerState {
        table: DosCounterTable {
            meta: DosTableMeta {
                num_sets: 0,
                ways: 0,
                total_slots: 0,
                seed: seed,
            },
            slots: EMPTY_DOS_SLOTS,
        },
        seed: seed,
        tables: tables,
        slots: slots,
    };
}

fn bind_dos_worker_state(offer: InformationalOffer&, worker_state: DosWorkerState&, now_ms: i64) {
    offer.dos_tables = worker_state.tables;
    offer.dos_slots = worker_state.slots;
    offer.dos_now_ms = now_ms;
}

fn bind_dos_offer(offer: InformationalOffer&, hooks: HookState&, now_ms: i64, active_error_doc: bool) {
    offer.dos_tables = hooks.dos_tables;
    offer.dos_slots = hooks.dos_slots;
    offer.dos_now_ms = now_ms;
    if active_error_doc {
        offer.skip_dos = true;
    }
}

fn dos_eval_packed_record<A, S>(
    routed: Context<A, S> & ,
    bytes: const u8[:],
    record_off: i64,
    trusted: HeaderRewriteSpan
) -> DosDecision {
    let offer .= routed.informational_output;
    if offer == null {
        return dos_allow_decision();
    }
    let tid = dos_packed_table_id(bytes, record_off);
    if tid < 0 || tid >= offer.dos_tables.len {
        return dos_allow_decision();
    }
    var slot_start: i64 = 0;
    for i in tid {
        slot_start += offer.dos_tables[i].total_slots;
    }
    let total = offer.dos_tables[tid].total_slots;
    if slot_start + total > offer.dos_slots.len {
        return dos_allow_decision();
    }
    let cfg = DosDetectorConfig {
        period_ms: dos_packed_period_ms(bytes, record_off),
        threshold: dos_packed_threshold(bytes, record_off),
        ban_period_ms: dos_packed_ban_period_ms(bytes, record_off),
        cache_size: dos_packed_cache_size(bytes, record_off),
        forwarded: dos_packed_forwarded(bytes, record_off),
        status_code: dos_packed_status(bytes, record_off),
        retry_after: dos_packed_retry_after(bytes, record_off),
        headers: [],
        body: [],
    };
    let peer = acl_resolve_peer(routed);
    let key = if cfg.forwarded && trusted.count > 0 {
        dos_canonical_key_from_resolved(
            resolve_client_ip_packed(
            routed.request,
            peer,
            AclAddrSource.Forwarded,
            bytes,
            trusted.start,
            trusted.count
            ),
            peer
        )
    } else {
        dos_canonical_key_from_peer(peer)
    };
    let now_ms = dos_resolve_now_ms(routed);
    return dos_counting_evaluate_raw(
        offer.dos_tables[tid],
        offer.dos_slots[slot_start..slot_start + total],
        key,
        now_ms,
        cfg
    );
}

fn maybe_dispatch_plan_dos_detector<R, A, S, C>(
    plan: RoutePlan<R>&,
    routed: Context<A, S> & ,
    entry: RouteEntry<R>,
    selected: RouteMatch,
    offer: InformationalOffer?
) -> bool {
    if !plan_dos_detector_enabled(plan) {
        return false;
    }
    if offer != null && (offer.skip_dos || offer.skip_acl) {
        return false;
    }
    let pending = routed.stream_start;
    if pending != null && pending.prefix_resume {
        return false;
    }
    let leaf = header_rewrite_leaf(plan, entry.scope, selected.route_id, routed.request.target);
    if leaf < 0 || leaf >= plan.rewrite_selections.len {
        return false;
    }
    let scope_sel = plan.rewrite_selections[leaf];
    let sel = scope_sel.dos_detector;
    if sel.count <= 0 || sel.start < 0 {
        return false;
    }
    let decision = dos_eval_packed_record(routed, plan.bytes, sel.start, scope_sel.acl_trusted);
    if decision.outcome == DosOutcome.Allow {
        return false;
    }
    write_dos_packed_response(routed, plan.bytes, sel.start, decision);
    C(routed.app, HandlerOutcome.Prepared);
    return true;
}

fn acl_dispatch_dos_detector<A, S, C>(
    routed: Context<A, S> & ,
    bytes: const u8[:],
    rule_off: i64
) -> bool {
    let offer .= routed.informational_output;
    if offer != null && (offer.skip_dos || offer.skip_acl) {
        return false;
    }
    let pending = routed.stream_start;
    if pending != null && pending.prefix_resume {
        return false;
    }
    let record_off = acl_read_i32_le(bytes, rule_off + 9) as i64;
    if record_off < 0 {
        return false;
    }
    let decision = dos_eval_packed_record(routed, bytes, record_off, HeaderRewriteSpan {
    });
    if decision.outcome == DosOutcome.Allow {
        return false;
    }
    write_dos_packed_response(routed, bytes, record_off, decision);
    C(routed.app, HandlerOutcome.Prepared);
    return true;
}
