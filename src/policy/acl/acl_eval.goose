namespace silly;

import src.handlers.context;
import src.response.response;
import src.response.responses;

struct AclEvalCache {
    has_direct: bool = false,
    direct_ip: ResolvedClientIp = ResolvedClientIp {
    },
    has_forwarded: bool = false,
    forwarded_ip: ResolvedClientIp = ResolvedClientIp {
    },
}

fn acl_span_bytes(bytes: const u8[:], span: AclSpan) -> const u8[:] {
    if span.len <= 0 {
        return "";
    }
    return bytes[span.offset..span.offset + span.len];
}

fn acl_resolve_cached_ip(
    request: Request,
    direct: PeerAddress,
    acl: CompiledAcl,
    source: AclAddrSource,
    cache: AclEvalCache&
) -> ResolvedClientIp {
    if source == AclAddrSource.Direct {
        if !cache.has_direct {
            cache.direct_ip = resolve_client_ip_packed(
                request,
                direct,
                AclAddrSource.Direct,
                acl.bytes,
                acl.trusted.offset,
                acl.trusted.len
            );
            cache.has_direct = true;
        }
        return cache.direct_ip;
    }
    if !cache.has_forwarded {
        cache.forwarded_ip = resolve_client_ip_packed(
            request,
            direct,
            AclAddrSource.Forwarded,
            acl.bytes,
            acl.trusted.offset,
            acl.trusted.len
        );
        cache.has_forwarded = true;
    }
    return cache.forwarded_ip;
}

fn acl_eval_predicate(
    request: Request,
    req_path: const u8[:],
    direct: PeerAddress,
    acl: CompiledAcl,
    pred: AclCompiledPredicate,
    cache: AclEvalCache&
) -> bool {
    var matched = false;
    if pred.kind == AclPredicateKind.Addr {
        let resolved = acl_resolve_cached_ip(request, direct, acl, pred.addr_source, cache);
        if resolved.valid && resolved.has_ipv4 {
            matched = trie_addr_match_packed(acl.bytes, pred.trie.offset, pred.trie.len, resolved.ipv4);
        }
    } else if pred.kind == AclPredicateKind.Path {
        let pattern = acl_span_bytes(acl.bytes, pred.value);
        matched = acl_match_path(req_path, pattern, pred.match_mode);
    } else if pred.kind == AclPredicateKind.Method {
        let methods = acl_span_bytes(acl.bytes, pred.value);
        matched = acl_match_methods(request.method, methods);
    } else {
        let name = acl_span_bytes(acl.bytes, pred.name);
        let value = acl_span_bytes(acl.bytes, pred.value);
        matched = acl_match_header(request, name, value, pred.match_mode, pred.ignore_case);
    }
    if pred.negated {
        return !matched;
    }
    return matched;
}

fn acl_decision_for_rule(acl: CompiledAcl, rule_idx: i64, rule: AclCompiledRule) -> AclDecision {
    var outcome = AclOutcome.Handled;
    if rule.action == AclAction.Allow {
        outcome = AclOutcome.Allow;
    } else if rule.action == AclAction.Use {
        outcome = AclOutcome.Use;
    }
    let hdrs = if rule.headers.len > 0 {
        acl.headers[rule.headers.offset..rule.headers.offset + rule.headers.len]
    } else {
        EMPTY_ACL_COMPILED_HEADERS
    };
    return AclDecision {
        outcome: outcome,
        action: rule.action,
        matched_rule: rule_idx,
        status: rule.status,
        handler_id: rule.handler_id,
        location: acl_span_bytes(acl.bytes, rule.location),
        body: acl_span_bytes(acl.bytes, rule.body),
        headers: hdrs,
        bytes: acl.bytes,
    };
}

fn evaluate_acl(request: Request, direct: PeerAddress, acl: CompiledAcl) -> AclDecision {
    let req_path = acl_request_path(request.target);
    var cache = AclEvalCache {
    };
    var ri: i64 = 0;
    while ri < acl.rules.len {
        let rule = acl.rules[ri];
        var all_match = true;
        var pi: i64 = 0;
        while pi < rule.predicates.len {
            let pred = acl.predicates[rule.predicates.offset + pi];
            if !acl_eval_predicate(request, req_path, direct, acl, pred, cache) {
                all_match = false;
                break;
            }
            pi += 1;
        }
        if all_match {
            return acl_decision_for_rule(acl, ri, rule);
        }
        ri += 1;
    }
    return AclDecision {
    };
}

fn write_acl_response<A, S>(ctx: Context<A, S> & , decision: AclDecision) -> bool {
    if decision.outcome != AclOutcome.Handled {
        return false;
    }
    if decision.action == AclAction.Deny {
        return respond_empty(ctx, 403) == ResponseError.None;
    }
    if decision.action == AclAction.Redirect {
        return respond_redirect(ctx, decision.status, decision.location) == ResponseError.None;
    }
    if decision.action == AclAction.Respond {
        var has_content_type = false;
        var hi: i64 = 0;
        while hi < decision.headers.len {
            let h = decision.headers[hi];
            let name = acl_span_bytes(decision.bytes, h.name);
            let value = acl_span_bytes(decision.bytes, h.value);
            if acl_bytes_eq(name, "content-type", true) {
                has_content_type = true;
            }
            if add_header(ctx.response, name, value) != ResponseError.None {
                return false;
            }
            hi += 1;
        }
        if decision.body.len > 0 && !has_content_type {
            if add_header(ctx.response, "Content-Type", "text/plain; charset=utf-8") != ResponseError.None {
                return false;
            }
        }
        return respond_bytes(ctx, decision.status, decision.body) == ResponseError.None;
    }
    return false;
}

fn apply_acl<A, S>(ctx: Context<A, S> & , acl: CompiledAcl) -> AclResult {
    let decision = evaluate_acl(ctx.request, client_addr(ctx), acl);
    if decision.outcome == AclOutcome.FallThrough || decision.outcome == AclOutcome.Allow {
        return AclResult.Continue;
    }
    if decision.outcome == AclOutcome.Use {
        return AclResult.Use;
    }
    write_acl_response(ctx, decision);
    return AclResult.Handled;
}

fn apply_acl_with<A, S, H>(ctx: Context<A, S> & , acl: CompiledAcl) -> AclResult {
    let decision = evaluate_acl(ctx.request, client_addr(ctx), acl);
    if decision.outcome == AclOutcome.FallThrough || decision.outcome == AclOutcome.Allow {
        return AclResult.Continue;
    }
    if decision.outcome == AclOutcome.Use {
        let handled = H(ctx, decision.handler_id);
        if ctx.response.phase != ResponsePhase.Empty || handled {
            return AclResult.Handled;
        }
        return AclResult.Continue;
    }
    write_acl_response(ctx, decision);
    return AclResult.Handled;
}
