namespace silly;

import src.policy.acl.acl_codec;
import src.policy.acl.acl_eval;
import src.policy.acl.acl_policy;
import src.policy.acl.acl_predicates;
import src.policy.acl.acl_types;
import src.policy.acl.client_ip;
import src.policy.acl.ip_addr;
import src.policy.acl.trie_addr;
import src.policy.acl.trie_addr_build;
import src.policy.header_rewrite.header_rewrite_types;
import src.routing.router.access_log_declaration;
import src.routing.types.route_types;

fn acl_router_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
        return false;
    }
    if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
        return false;
    }
    if router.current_access_path_scope < 0 || !literal_policy_prefix(router) {
        route_fail(router, RouteError.InvalidPolicy);
        return false;
    }
    return true;
}

fn acl_push_decl<R>(router: Router<R>&, op: HeaderRewrite, name_start: i64,
    name_bytes: i64, value_bytes: i64) {
        access_log_scope_root(router);
        if router.rewrite_declarations.len >= ACL_DECLS_MAX {
            route_fail(router, RouteError.PolicyLimit);
            return;
        }
        router.rewrite_declarations.push(HeaderRewriteDeclaration {
            command: HeaderRewriteCommand {
                operation: op,
                name_start: name_start,
                name_bytes: name_bytes,
                value_start: 0,
                value_bytes: value_bytes,
            },
            phase: HeaderRewritePhase.All,
            scope: router.current_access_path_scope,
        });
    }

fn acl_trusted_proxy<R>(router: Router<R>&, cidr: const u8[:]) {
    if !acl_router_ready(router) {
        return;
    }
    var parsed: Ipv4Cidr = Ipv4Cidr {
    };
    if !parse_ipv4_cidr(cidr, parsed) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    if router.bytes.len + cidr.len > router.limits.storage_bytes_max {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    let span = acl_pack_bytes_span(router.bytes, cidr);
    acl_push_decl(router, HeaderRewrite.AclTrustedProxy, span.offset, span.len, 0);
}

fn acl_trusted_proxies<R>(router: Router<R>&, cidrs: const(const u8[:])[:]) {
    for i in cidrs.len {
        acl_trusted_proxy(router, cidrs[i]);
        if router.issue.error != RouteError.None {
            return;
        }
    }
}

fn maybe_dispatch_plan_acl<R, A, S, H, C>(plan: RoutePlan<R>&, routed: Context<A, S> & ,
    entry: RouteEntry<R>, selected: RouteMatch, offer: InformationalOffer?) -> bool {
        if !plan_acl_enabled(plan) {
            return false;
        }
        if offer && offer.skip_acl {
            return false;
        }
        let pending .= routed.stream_start;
        if pending && pending.prefix_resume {
            let first = pending.prefix_action;
            let end = entry.prefix_action_start + entry.prefix_action_count;
            if first >= 0 && first < plan.prefix_actions.len
                && (first < entry.prefix_action_start || first >= end) {
                    return acl_resume_use(plan, routed, first, H, C);
            }
            return false;
        }
        let leaf = header_rewrite_leaf(plan, entry.scope, selected.route_id, routed.request.target);
        if leaf >= 0 && leaf < plan.rewrite_selections.len {
            let sel = plan.rewrite_selections[leaf];
            if sel.acl.count > 0 && dispatch_plan_acl(plan, routed, sel, H, C) {
                return true;
            }
        }
        return false;
    }

fn acl_pack_predicates(bytes: u8[>..]&, predicates: const AclPredicateSpec[:]) -> i64 {
    var pred_starts: i64[>..] = [];
    var pred_lens: i64[>..] = [];
    var pred_trie_offs: i64[>..] = [];
    var pred_trie_lens: i64[>..] = [];
    for i in predicates.len {
        let p = predicates[i];
        let pn = acl_pack_bytes_span(bytes, p.name);
        let pv = acl_pack_bytes_span(bytes, p.value);
        pred_starts.push(pn.offset);
        pred_lens.push(pn.len);
        pred_starts.push(pv.offset);
        pred_lens.push(pv.len);
        if p.kind == AclPredicateKind.Addr {
            var trie = TrieAddr {
            };
            for j in p.cidrs.len {
                var c = Ipv4Cidr {
                };
                if parse_ipv4_cidr(p.cidrs[j], c) {
                    let _ = trie_addr_add_cidr(trie, c);
                }
            }
            let ts = acl_codec_pack_trie(bytes, trie);
            pred_trie_offs.push(ts.offset);
            pred_trie_lens.push(ts.len);
        } else {
            pred_trie_offs.push(0);
            pred_trie_lens.push(0);
        }
    }
    let preds_off = bytes.len;
    for i in predicates.len {
        let p = predicates[i];
        bytes.push(acl_kind_to_u8(p.kind));
        bytes.push(acl_mode_to_u8(p.match_mode));
        bytes.push(acl_addr_source_to_u8(p.addr_source));
        bytes.push(if p.negated {
            1
        } else {
            0
        });
        bytes.push(if p.ignore_case {
            1
        } else {
            0
        });
        acl_pack_i32_le(bytes, pred_starts[i * 2] as i32);
        acl_pack_i32_le(bytes, pred_lens[i * 2] as i32);
        acl_pack_i32_le(bytes, pred_starts[i * 2 + 1] as i32);
        acl_pack_i32_le(bytes, pred_lens[i * 2 + 1] as i32);
        acl_pack_i32_le(bytes, pred_trie_offs[i] as i32);
        acl_pack_i32_le(bytes, pred_trie_lens[i] as i32);
    }
    return preds_off;
}

fn acl_pack_decl_spec(bytes: u8[>..]&, spec: AclRuleSpec, scope_id: i64) -> AclSpan {
    let start = bytes.len;
    let loc_span = acl_pack_bytes_span(bytes, spec.location);
    let body_span = acl_pack_bytes_span(bytes, spec.body);
    var h_n_offs: i64[..16] = [];
    var h_n_lens: i64[..16] = [];
    var h_v_offs: i64[..16] = [];
    var h_v_lens: i64[..16] = [];
    for i in spec.headers.len {
        let n_span = acl_pack_bytes_span(bytes, spec.headers[i].name);
        let v_span = acl_pack_bytes_span(bytes, spec.headers[i].value);
        h_n_offs.push(n_span.offset);
        h_n_lens.push(n_span.len);
        h_v_offs.push(v_span.offset);
        h_v_lens.push(v_span.len);
    }
    let preds_off = acl_pack_predicates(bytes, spec.predicates);
    let hdr_table_off = bytes.len;
    for i in spec.headers.len {
        acl_pack_i32_le(bytes, h_n_offs[i] as i32);
        acl_pack_i32_le(bytes, h_n_lens[i] as i32);
        acl_pack_i32_le(bytes, h_v_offs[i] as i32);
        acl_pack_i32_le(bytes, h_v_lens[i] as i32);
    }
    let rule_off = bytes.len;
    acl_pack_i32_le(bytes, scope_id as i32);
    bytes.push(acl_action_to_u8(spec.action));
    acl_pack_i32_le(bytes, spec.status);
    acl_pack_i32_le(bytes, spec.handler_id as i32);
    acl_pack_i32_le(bytes, loc_span.offset as i32);
    acl_pack_i32_le(bytes, loc_span.len as i32);
    acl_pack_i32_le(bytes, body_span.offset as i32);
    acl_pack_i32_le(bytes, body_span.len as i32);
    acl_pack_i32_le(bytes, spec.headers.len as i32);
    acl_pack_i32_le(bytes, hdr_table_off as i32);
    acl_pack_i32_le(bytes, spec.predicates.len as i32);
    acl_pack_i32_le(bytes, preds_off as i32);
    return AclSpan {
        offset: rule_off,
        len: ACL_RULE_RECORD_BYTES,
    };
}

fn acl_rule<R>(router: Router<R>&, spec: AclRuleSpec) {
    if !acl_router_ready(router) {
        return;
    }
    if spec.predicates.len > ACL_PREDICATES_PER_RULE_MAX
        || spec.headers.len > ACL_HEADERS_PER_RULE_MAX
        || spec.body.len > ACL_BODY_BYTES_MAX
        || spec.location.len > ACL_LOCATION_BYTES_MAX {
            route_fail(router, RouteError.InvalidPolicy);
            return;
    }
    let span = acl_pack_decl_spec(router.bytes, spec, router.current_access_path_scope);
    if router.bytes.len > router.limits.storage_bytes_max {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    acl_push_decl(router, HeaderRewrite.AclRule, span.offset, span.len, 0);
}

fn acl_allow<R>(router: Router<R>&, predicates: const AclPredicateSpec[:]) {
    acl_rule(router, AclRuleSpec {
        action: AclAction.Allow,
        predicates: predicates,
    });
}

fn acl_deny<R>(router: Router<R>&, predicates: const AclPredicateSpec[:], status: i32 = 403) {
    acl_rule(router, AclRuleSpec {
        action: AclAction.Deny,
        status: status,
        predicates: predicates,
    });
}

fn acl_redirect<R>(router: Router<R>&, predicates: const AclPredicateSpec[:],
    location: const u8[:], status: i32 = 302) {
        acl_rule(router, AclRuleSpec {
            action: AclAction.Redirect,
            status: status,
            location: location,
            predicates: predicates,
        });
    }

fn acl_respond<R>(router: Router<R>&, predicates: const AclPredicateSpec[:],
    status: i32, body: const u8[:] = "",
    headers: const AclHeaderSpec[:] = EMPTY_ACL_HEADERS) {
        acl_rule(router, AclRuleSpec {
            action: AclAction.Respond,
            status: status,
            body: body,
            headers: headers,
            predicates: predicates,
        });
    }

fn acl_use<R>(router: Router<R>&, predicates: const AclPredicateSpec[:], action: R) {
    if !acl_router_ready(router) {
        return;
    }
    let handler_id = router.prefix_actions.len;
    router.prefix_actions.push(action);
    acl_rule(router, AclRuleSpec {
        action: AclAction.Use,
        handler_id: handler_id,
        predicates: predicates,
    });
}

fn acl_leaf_lineage<R>(router: Router<R>&, leaf: i64) -> i64[>..] {
    var lineage: i64[>..] = [];
    var current = leaf;
    for step in router.access_log_path_scopes.len {
        lineage.push(current);
        let parent = router.access_log_path_scopes[current].parent;
        if parent < 0 || parent == current {
            break;
        }
        current = parent;
    }
    var ordered: i64[>..] = [];
    for i in lineage.len {
        ordered.push(lineage[lineage.len - 1 - i]);
    }
    return ordered;
}

fn prepare_acl_leaf<R>(router: Router<R>&, leaf: i64, total: i64&) -> HeaderRewriteSpan {
    let lineage = acl_leaf_lineage(router, leaf);
    let start = router.bytes.len;
    var count: i64 = 0;
    for idx in lineage.len {
        let scope = lineage[idx];
        var scope_count: i64 = 0;
        for decl in router.rewrite_declarations {
            if decl.command.operation == HeaderRewrite.AclRule && decl.scope == scope {
                scope_count += 1;
                if scope_count > ACL_RULES_PER_SCOPE_MAX {
                    route_fail(router, RouteError.PolicyLimit);
                    return HeaderRewriteSpan {
                    };
                }
                total += 1;
                if total > ACL_COMPILED_RULES_MAX {
                    route_fail(router, RouteError.PolicyLimit);
                    return HeaderRewriteSpan {
                    };
                }
                if router.bytes.len + ACL_RULE_RECORD_BYTES > router.limits.storage_bytes_max {
                    route_fail(router, RouteError.StorageLimit);
                    return HeaderRewriteSpan {
                    };
                }
                let src_off = decl.command.name_start;
                for b in ACL_RULE_RECORD_BYTES {
                    router.bytes.push(router.bytes[src_off + b]);
                }
                count += 1;
            }
        }
    }
    return HeaderRewriteSpan {
        start: start,
        count: count,
    };
}

fn prepare_acl_trusted_leaf<R>(router: Router<R>&, leaf: i64) -> HeaderRewriteSpan {
    let lineage = acl_leaf_lineage(router, leaf);
    var idx = lineage.len - 1;
    while idx >= 0 {
        let scope = lineage[idx];
        var has_any = false;
        var cleared = false;
        for decl in router.rewrite_declarations {
            if decl.command.operation == HeaderRewrite.AclTrustedProxy && decl.scope == scope {
                has_any = true;
                cleared = decl.command.value_bytes != 0;
            }
        }
        if has_any {
            if cleared {
                return HeaderRewriteSpan {
                };
            }
            var trie = TrieAddr {
            };
            for decl in router.rewrite_declarations {
                if decl.command.operation == HeaderRewrite.AclTrustedProxy
                    && decl.scope == scope && decl.command.value_bytes == 0 {
                        let s = decl.command.name_start;
                        let e = s + decl.command.name_bytes;
                        var c = Ipv4Cidr {
                        };
                        if parse_ipv4_cidr(router.bytes[s..e], c) {
                            let _ = trie_addr_add_cidr(trie, c);
                        }
                }
            }
            let span = acl_codec_pack_trie(router.bytes, trie);
            if router.bytes.len > router.limits.storage_bytes_max {
                route_fail(router, RouteError.StorageLimit);
                return HeaderRewriteSpan {
                };
            }
            return HeaderRewriteSpan {
                start: span.offset,
                count: span.len,
            };
        }
        idx -= 1;
    }
    return HeaderRewriteSpan {
    };
}

fn acl_eval_packed_pred<A, S>(routed: Context<A, S> & , bytes: const u8[:], pred_off: i64,
    ip_cache: AclIpCache&, trusted_off: i64, trusted_count: i64) -> bool {
        let kind = acl_u8_to_kind(bytes[pred_off]);
        let mode = acl_u8_to_mode(bytes[pred_off + 1]);
        let addr_src = acl_u8_to_addr_source(bytes[pred_off + 2]);
        let negated = bytes[pred_off + 3] != 0;
        let ignore_case = bytes[pred_off + 4] != 0;
        let name_off = acl_read_i32_le(bytes, pred_off + 5);
        let name_len = acl_read_i32_le(bytes, pred_off + 9);
        let val_off = acl_read_i32_le(bytes, pred_off + 13);
        let val_len = acl_read_i32_le(bytes, pred_off + 17);
        let trie_off = acl_read_i32_le(bytes, pred_off + 21);
        let trie_count = acl_read_i32_le(bytes, pred_off + 25);
        var matched = false;
        if kind == AclPredicateKind.Addr {
            var ip = if addr_src == AclAddrSource.Direct {
                ip_cache.direct
            } else {
                ip_cache.fwd
            };
            if !ip.valid {
                let peer = acl_resolve_peer(routed);
                ip = resolve_client_ip_packed(routed.request, peer, addr_src, bytes,
                    trusted_off, trusted_count);
                if addr_src == AclAddrSource.Direct {
                    ip_cache.direct = ip;
                } else {
                    ip_cache.fwd = ip;
                }
            }
            if ip.has_ipv4 {
                matched = acl_trie_bytes_match_u32(bytes, trie_off, trie_count, ip.ipv4);
            }
        } else if kind == AclPredicateKind.Path {
            matched = acl_match_string(acl_request_path(routed.request.target),
                acl_bytes_slice(bytes, val_off, val_len), mode, ignore_case);
        } else if kind == AclPredicateKind.Method {
            matched = acl_match_methods(routed.request.method, acl_bytes_slice(bytes, val_off, val_len));
        } else {
            matched = acl_match_header(routed.request, acl_bytes_slice(bytes, name_off, name_len),
                acl_bytes_slice(bytes, val_off, val_len), mode, ignore_case);
        }
        return if negated {
            !matched
        } else {
            matched
        };
    }

fn dispatch_plan_acl<R, A, S, H, C>(plan: RoutePlan<R>&, routed: Context<A, S> & ,
    sel: HeaderRewriteSelection) -> bool {
        var ip_cache = AclIpCache {
            direct: ResolvedClientIp {
            },
            fwd: ResolvedClientIp {
            },
        };
        var skip_scope: i64 = -1;
        for i in sel.acl.count {
            let rule_off = sel.acl.start + i * ACL_RULE_RECORD_BYTES;
            let scope_id = acl_read_i32_le(plan.bytes, rule_off) as i64;
            if skip_scope == scope_id {
                continue;
            }
            skip_scope = -1;
            let pred_count = acl_read_i32_le(plan.bytes, rule_off + 37) as i64;
            let preds_off = acl_read_i32_le(plan.bytes, rule_off + 41) as i64;
            var all_match = true;
            for p in pred_count {
                let pred_off = preds_off + p * ACL_PRED_RECORD_BYTES;
                if !acl_eval_packed_pred(routed, plan.bytes, pred_off,
                    ip_cache, sel.acl_trusted.start, sel.acl_trusted.count) {
                        all_match = false;
                        break;
                    }
            }
            if !all_match {
                continue;
            }
            let action = acl_u8_to_action(plan.bytes[rule_off + 4]);
            if action == AclAction.Allow {
                skip_scope = scope_id;
                continue;
            }
            if action == AclAction.Use {
                let handler_id = acl_read_i32_le(plan.bytes, rule_off + 9) as i64;
                routed.prefix_attempt = true;
                routed.attempt_disposition = AttemptDisposition.Final;
                endpoint(routed, plan.prefix_actions[handler_id], H);
                let pending = routed.stream_start;
                if routed.attempt_disposition == AttemptDisposition.Pending && pending {
                    pending.prefix_action = handler_id;
                    return true;
                }
                if routed.attempt_disposition == AttemptDisposition.Declined {
                    routed.prefix_attempt = false;
                    continue;
                }
                C(routed.app, handler_outcome(routed.response, RouteSelection.Matched));
                return true;
            }
            if action == AclAction.BasicAuth {
                let auth_off = acl_read_i32_le(plan.bytes, rule_off + 9) as i64;
                if acl_dispatch_basic_auth(routed, plan.bytes, auth_off, C) {
                    return true;
                }
                continue;
            }
            acl_write_packed_response(routed, plan.bytes, rule_off, action);
            C(routed.app, HandlerOutcome.Prepared);
            return true;
        }
        return false;
    }
