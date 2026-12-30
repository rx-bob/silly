namespace silly;

struct CompiledAcl {
    rules: const AclCompiledRule[:] = EMPTY_ACL_COMPILED_RULES,
    predicates: const AclCompiledPredicate[:] = EMPTY_ACL_COMPILED_PREDICATES,
    headers: const AclHeaderEntry[:] = EMPTY_ACL_COMPILED_HEADERS,
    trusted: AclSpan = AclSpan {
    },
    bytes: const u8[:] = EMPTY_ACL_BYTES,
}

root struct AclPolicy {
    error: AclError = AclError.None,
    rules: AclCompiledRule[>..] = [],
    predicates: AclCompiledPredicate[>..] = [],
    headers: AclHeaderEntry[>..] = [],
    trusted_trie: TrieAddr = TrieAddr {
    },
    trusted_span: AclSpan = AclSpan {
    },
    bytes: u8[>..] = [],
}

fn acl_policy_fail(policy: AclPolicy&, err: AclError) {
    if policy.error == AclError.None {
        policy.error = err;
    }
}

fn acl_append_bytes(dst: u8[>..]&, src: const u8[:]) -> AclSpan {
    let off = dst.len;
    var i: i64 = 0;
    while i < src.len {
        dst.push(src[i]);
        i += 1;
    }
    return AclSpan {
        offset: off,
        len: src.len,
    };
}

fn acl_append_le_i32(dst: u8[>..]&, val: i32) {
    let u: i64 = if val < 0 {
        (val as i64) + 4294967296
    } else {
        val
    };
    dst.push((u & 255) as u8);
    dst.push(((u >> 8) & 255) as u8);
    dst.push(((u >> 16) & 255) as u8);
    dst.push(((u >> 24) & 255) as u8);
}

fn acl_pack_trie(dst: u8[>..]&, trie: TrieAddr&) -> AclSpan {
    let off = dst.len;
    let count = trie.nodes.len;
    var i: i64 = 0;
    while i < count {
        let node = trie.nodes[i];
        acl_append_le_i32(dst, node.child0);
        acl_append_le_i32(dst, node.child1);
        let term: u8 = if node.terminal {
            1
        } else {
            0
        };
        dst.push(term);
        i += 1;
    }
    return AclSpan {
        offset: off,
        len: count,
    };
}

fn acl_policy_view(policy: AclPolicy&) -> CompiledAcl {
    return CompiledAcl {
        rules: policy.rules,
        predicates: policy.predicates,
        headers: policy.headers,
        trusted: policy.trusted_span,
        bytes: policy.bytes,
    };
}

fn add_trusted_proxy(policy: AclPolicy&, cidr_text: const u8[:]) {
    if policy.error != AclError.None {
        return;
    }
    if policy.trusted_trie.entry_count >= ACL_TRUSTED_PROXIES_MAX {
        acl_policy_fail(policy, AclError.TrieLimit);
        return;
    }
    let err = trie_addr_add(policy.trusted_trie, cidr_text);
    if err != AclError.None {
        acl_policy_fail(policy, err);
        return;
    }
    policy.trusted_span = acl_pack_trie(policy.bytes, policy.trusted_trie);
}

fn set_trusted_proxies(policy: AclPolicy&, cidrs: const u8[:][:]) {
    if policy.error != AclError.None {
        return;
    }
    trie_addr_clear(policy.trusted_trie);
    var i: i64 = 0;
    while i < cidrs.len {
        if policy.trusted_trie.entry_count >= ACL_TRUSTED_PROXIES_MAX {
            acl_policy_fail(policy, AclError.TrieLimit);
            return;
        }
        let err = trie_addr_add(policy.trusted_trie, cidrs[i]);
        if err != AclError.None {
            acl_policy_fail(policy, err);
            return;
        }
        i += 1;
    }
    policy.trusted_span = acl_pack_trie(policy.bytes, policy.trusted_trie);
}

fn acl_compile_predicate(policy: AclPolicy&, spec: AclPredicateSpec) -> AclCompiledPredicate {
    var pred = AclCompiledPredicate {
        kind: spec.kind,
        match_mode: spec.match_mode,
        addr_source: spec.addr_source,
        negated: spec.negated,
        ignore_case: spec.ignore_case,
    };
    if spec.kind == AclPredicateKind.Addr {
        if spec.cidrs.len == 0 {
            acl_policy_fail(policy, AclError.InvalidCidr);
            return pred;
        }
        var trie = TrieAddr {
        };
        let err = trie_addr_add_many(trie, spec.cidrs);
        if err != AclError.None {
            acl_policy_fail(policy, err);
            return pred;
        }
        pred.trie = acl_pack_trie(policy.bytes, trie);
        return pred;
    }
    if spec.kind == AclPredicateKind.Path {
        if !valid_acl_path(spec.value) {
            acl_policy_fail(policy, AclError.InvalidPath);
            return pred;
        }
        pred.value = acl_append_bytes(policy.bytes, spec.value);
        return pred;
    }
    if spec.kind == AclPredicateKind.Method {
        if !valid_acl_method_list(spec.value) {
            acl_policy_fail(policy, AclError.InvalidMethod);
            return pred;
        }
        pred.value = acl_append_bytes(policy.bytes, spec.value);
        return pred;
    }
    if spec.name.len == 0 {
        acl_policy_fail(policy, AclError.InvalidHeader);
        return pred;
    }
    pred.name = acl_append_bytes(policy.bytes, spec.name);
    pred.value = acl_append_bytes(policy.bytes, spec.value);
    return pred;
}

fn acl_validate_rule(policy: AclPolicy&, rule: AclRuleSpec) -> bool {
    if policy.rules.len >= ACL_RULES_PER_SCOPE_MAX {
        acl_policy_fail(policy, AclError.RuleLimit);
        return false;
    }
    if rule.predicates.len > ACL_PREDICATES_PER_RULE_MAX {
        acl_policy_fail(policy, AclError.PredicateLimit);
        return false;
    }
    if rule.headers.len > ACL_HEADERS_PER_RULE_MAX {
        acl_policy_fail(policy, AclError.InvalidHeader);
        return false;
    }
    if rule.action == AclAction.Redirect {
        if !valid_acl_redirect_status(rule.status) {
            acl_policy_fail(policy, AclError.InvalidStatus);
            return false;
        }
        if !valid_acl_location(rule.location) {
            acl_policy_fail(policy, AclError.InvalidLocation);
            return false;
        }
    } else if rule.action == AclAction.Respond {
        if !valid_acl_respond_status(rule.status) {
            acl_policy_fail(policy, AclError.InvalidStatus);
            return false;
        }
        if rule.body.len > ACL_BODY_BYTES_MAX {
            acl_policy_fail(policy, AclError.StorageLimit);
            return false;
        }
        var hi: i64 = 0;
        while hi < rule.headers.len {
            let h = rule.headers[hi];
            if !valid_acl_response_header(h.name, h.value) {
                acl_policy_fail(policy, AclError.InvalidHeader);
                return false;
            }
            hi += 1;
        }
    }
    return true;
}

fn add_rule(policy: AclPolicy&, rule: AclRuleSpec) {
    if policy.error != AclError.None {
        return;
    }
    if !acl_validate_rule(policy, rule) {
        return;
    }
    let pred_off = policy.predicates.len;
    var pi: i64 = 0;
    while pi < rule.predicates.len {
        let compiled_pred = acl_compile_predicate(policy, rule.predicates[pi]);
        if policy.error != AclError.None {
            return;
        }
        policy.predicates.push(compiled_pred);
        pi += 1;
    }
    let hdr_off = policy.headers.len;
    if rule.action == AclAction.Respond {
        var hi: i64 = 0;
        while hi < rule.headers.len {
            let h = rule.headers[hi];
            policy.headers.push(AclHeaderEntry {
                name: acl_append_bytes(policy.bytes, h.name),
                value: acl_append_bytes(policy.bytes, h.value),
            });
            hi += 1;
        }
    }
    var compiled_rule = AclCompiledRule {
        action: rule.action,
        status: rule.status,
        handler_id: rule.handler_id,
        headers: AclSpan {
            offset: hdr_off,
            len: rule.headers.len,
        },
        predicates: AclSpan {
            offset: pred_off,
            len: rule.predicates.len,
        },
    };
    if rule.action == AclAction.Redirect {
        compiled_rule.location = acl_append_bytes(policy.bytes, rule.location);
    } else if rule.action == AclAction.Respond {
        compiled_rule.body = acl_append_bytes(policy.bytes, rule.body);
    }
    policy.rules.push(compiled_rule);
}

fn allow(policy: AclPolicy&, predicates: const AclPredicateSpec[:]) {
    add_rule(policy, AclRuleSpec {
        action: AclAction.Allow,
        predicates: predicates,
    });
}

fn deny(policy: AclPolicy&, predicates: const AclPredicateSpec[:]) {
    add_rule(policy, AclRuleSpec {
        action: AclAction.Deny,
        status: 403,
        predicates: predicates,
    });
}

fn redirect(policy: AclPolicy&, status: i32, location: const u8[:], predicates: const AclPredicateSpec[:]) {
    add_rule(policy, AclRuleSpec {
        action: AclAction.Redirect,
        status: status,
        location: location,
        predicates: predicates,
    });
}

fn respond(
    policy: AclPolicy&,
    status: i32,
    body: const u8[:],
    headers: const AclHeaderSpec[:],
    predicates: const AclPredicateSpec[:]
) {
    add_rule(policy, AclRuleSpec {
        action: AclAction.Respond,
        status: status,
        body: body,
        headers: headers,
        predicates: predicates,
    });
}

fn use_handler(policy: AclPolicy&, handler_id: i64, predicates: const AclPredicateSpec[:]) {
    add_rule(policy, AclRuleSpec {
        action: AclAction.Use,
        handler_id: handler_id,
        predicates: predicates,
    });
}

fn acl_unconditional() -> const AclPredicateSpec[:] {
    return EMPTY_ACL_PREDICATES;
}

fn acl_when_addr_cidr(cidrs: const u8[:][:], negated: bool = false) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Addr,
        addr_source: AclAddrSource.Forwarded,
        negated: negated,
        cidrs: cidrs,
    };
}

fn acl_when_direct_addr(cidrs: const u8[:][:], negated: bool = false) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Addr,
        addr_source: AclAddrSource.Direct,
        negated: negated,
        cidrs: cidrs,
    };
}

fn acl_when_path_exact(path: const u8[:], negated: bool = false) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Path,
        match_mode: AclStringMatch.Exact,
        negated: negated,
        value: path,
    };
}

fn acl_when_path_prefix(prefix: const u8[:], negated: bool = false) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Path,
        match_mode: AclStringMatch.Prefix,
        negated: negated,
        value: prefix,
    };
}

fn acl_when_method(methods: const u8[:], negated: bool = false) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Method,
        negated: negated,
        value: methods,
    };
}

fn acl_when_header(
    name: const u8[:],
    value: const u8[:],
    mode: AclStringMatch = AclStringMatch.Exact,
    ignore_case: bool = false,
    negated: bool = false
) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Header,
        match_mode: mode,
        ignore_case: ignore_case,
        negated: negated,
        name: name,
        value: value,
    };
}

fn acl_when_user_agent_contains(
    substring: const u8[:],
    ignore_case: bool = false,
    negated: bool = false
) -> AclPredicateSpec {
    return AclPredicateSpec {
        kind: AclPredicateKind.Header,
        match_mode: AclStringMatch.Contains,
        ignore_case: ignore_case,
        negated: negated,
        name: "user-agent",
        value: substring,
    };
}
