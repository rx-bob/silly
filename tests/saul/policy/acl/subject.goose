namespace acl_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct TrieState {
    valid: bool = true,
    matched: bool = false,
    prefix_len: i64 = 0,
    node_count: i64 = 0,
}

struct ClientIpState {
    valid: bool = true,
    source_code: i64 = 0,
    ip_code: i64 = 0,
    spoof_rejected: bool = false,
}

struct AclEvalState {
    outcome_code: i64 = 0,
    status: i64 = 0,
    matched_rule: i64 = 0,
    downstream_ran: bool = false,
}

fn trie_snapshot(s: TrieState&) -> u8[>..] {
    let v = if s.valid {
        "true"
    } else {
        "false"
    };
    let m = if s.matched {
        "true"
    } else {
        "false"
    };
    return str(
        "{\"status\":\"accepted\",\"state\":{\"valid\":",
        v,
        ",\"matched\":",
        m,
        ",\"prefix_len\":",
        s.prefix_len,
        ",\"node_count\":",
        s.node_count,
        "}}"
    );
}

fn client_ip_snapshot(s: ClientIpState&) -> u8[>..] {
    let v = if s.valid {
        "true"
    } else {
        "false"
    };
    let sr = if s.spoof_rejected {
        "true"
    } else {
        "false"
    };
    return str(
        "{\"status\":\"accepted\",\"state\":{\"valid\":",
        v,
        ",\"source_code\":",
        s.source_code,
        ",\"ip_code\":",
        s.ip_code,
        ",\"spoof_rejected\":",
        sr,
        "}}"
    );
}

fn acl_eval_snapshot(s: AclEvalState&) -> u8[>..] {
    let dr = if s.downstream_ran {
        "true"
    } else {
        "false"
    };
    return str(
        "{\"status\":\"accepted\",\"state\":{\"outcome_code\":",
        s.outcome_code,
        ",\"status\":",
        s.status,
        ",\"matched_rule\":",
        s.matched_rule,
        ",\"downstream_ran\":",
        dr,
        "}}"
    );
}

fn eval_trie(
    s: TrieState&,
    cidr: const u8[:],
    ip: const u8[:],
    prefix_len: i64,
    node_count: i64
) -> bool {
    var trie = silly::TrieAddr {
    };
    let err = silly::trie_addr_add(trie, cidr);
    s.valid = err == silly::AclError.None;
    if s.valid && ip.len > 0 {
        s.matched = silly::trie_addr_match_ip(silly::trie_addr_view(trie), ip);
    } else {
        s.matched = false;
    }
    s.prefix_len = prefix_len;
    s.node_count = node_count;
    return true;
}

fn run_trie_case(s: TrieState&, case_id: i64) -> bool {
    if case_id == 0 {
        let ok = eval_trie(s, "0.0.0.0/0", "203.0.113.7", 0, 1);
        if ACTIVE_FAULT == 1 {
            s.matched = false;
        }
        return ok;
    }
    if case_id == 1 {
        return eval_trie(s, "192.0.2.10/32", "192.0.2.10", 32, 1);
    }
    if case_id == 2 {
        return eval_trie(s, "10.20.30.0/24", "10.20.30.42", 24, 1);
    }
    if case_id == 3 {
        return eval_trie(s, "10.20.30.0/24", "10.20.31.42", 24, 1);
    }
    if case_id == 4 {
        return eval_trie(s, "10.20.30.0/24", "::ffff:10.20.30.99", 24, 1);
    }
    if case_id == 5 {
        let ok = eval_trie(s, "0.0.0.0/0", "2001:db8::1", 0, 1);
        if ACTIVE_FAULT == 2 {
            s.matched = true;
        }
        return ok;
    }
    if case_id == 6 {
        return eval_trie(s, "999.0.0.1/24", "", 0, 0);
    }
    return eval_trie(s, "10.20.30.0/24", "not-an-ip", 24, 1);
}

fn ip_code_of(resolved: silly::ResolvedClientIp) -> i64 {
    if !resolved.valid {
        return 0;
    }
    if resolved.text == "198.51.100.10" {
        return 1;
    }
    if resolved.text == "203.0.113.5" {
        return 2;
    }
    if resolved.text == "203.0.113.1" {
        return 3;
    }
    if resolved.text == "203.0.113.9" {
        return 4;
    }
    return 5;
}

fn source_code_of(resolved: silly::ResolvedClientIp) -> i64 {
    if !resolved.valid {
        return 0;
    }
    if resolved.source == silly::ClientIpSource.ForwardedHeader {
        return 2;
    }
    return 1;
}

fn make_peer_v4(text: const u8[:], a: u8, b: u8, c: u8, d: u8) -> silly::PeerAddress {
    var peer = silly::PeerAddress {
        family: silly::PeerFamily.Ipv4,
        origin: silly::PeerOrigin.OsPeer,
        port: 443,
    };
    peer.raw.push(a);
    peer.raw.push(b);
    peer.raw.push(c);
    peer.raw.push(d);
    for ch in text {
        peer.text.push(ch);
    }
    return peer;
}

fn make_req(hdrs: silly::HeaderView[>..]&, path: const u8[:], xff: const u8[:]) -> silly::Request {
    hdrs.clear();
    if xff.len > 0 {
        hdrs.push(silly::HeaderView {
            name: "X-Forwarded-For",
            value: xff,
        });
    }
    return silly::Request {
        method: "GET",
        target: path,
        headers: hdrs,
    };
}

fn eval_client_ip(
    s: ClientIpState&,
    peer: silly::PeerAddress,
    xff: const u8[:],
    mode: silly::AclAddrSource,
    spoof_rejected: bool
) -> bool {
    var trusted = silly::TrieAddr {
    };
    let _ = silly::trie_addr_add(trusted, "10.0.0.0/8");
    let view = silly::trie_addr_view(trusted);
    var hdrs: silly::HeaderView[>..] = [];
    let req = make_req(hdrs, "/", xff);
    let res = silly::resolve_client_ip_from_endpoints(req, peer, mode, view);
    s.valid = res.valid;
    s.source_code = source_code_of(res);
    s.ip_code = ip_code_of(res);
    s.spoof_rejected = spoof_rejected;
    return true;
}

fn run_client_ip_tail(s: ClientIpState&, case_id: i64) -> bool {
    let p_proxy = make_peer_v4("10.0.0.5", 10, 0, 0, 5);
    let p_ext = make_peer_v4("198.51.100.10", 198, 51, 100, 10);
    if case_id == 4 {
        let ok = eval_client_ip(
            s,
            p_proxy,
            "203.0.113.1, bad-hop, 203.0.113.9",
            silly::AclAddrSource.Forwarded,
            true
        );
        if ACTIVE_FAULT == 5 {
            s.ip_code = 3;
            s.spoof_rejected = false;
        }
        return ok;
    }
    if case_id == 5 {
        return eval_client_ip(s, p_ext, "", silly::AclAddrSource.Forwarded, false);
    }
    return eval_client_ip(s, silly::PeerAddress {
    }, "", silly::AclAddrSource.Direct, false);
}

fn run_client_ip_case(s: ClientIpState&, case_id: i64) -> bool {
    let p_ext = make_peer_v4("198.51.100.10", 198, 51, 100, 10);
    let p_proxy = make_peer_v4("10.0.0.5", 10, 0, 0, 5);
    if case_id == 0 {
        return eval_client_ip(s, p_ext, "203.0.113.5", silly::AclAddrSource.Direct, false);
    }
    if case_id == 1 {
        let ok = eval_client_ip(s, p_ext, "203.0.113.5", silly::AclAddrSource.Forwarded, true);
        if ACTIVE_FAULT == 3 {
            s.source_code = 2;
            s.ip_code = 2;
            s.spoof_rejected = false;
        }
        return ok;
    }
    if case_id == 2 {
        let ok = eval_client_ip(
            s,
            p_proxy,
            "203.0.113.1, 203.0.113.5, 10.0.0.2",
            silly::AclAddrSource.Forwarded,
            false
        );
        if ACTIVE_FAULT == 4 {
            s.ip_code = 3;
        }
        return ok;
    }
    if case_id == 3 {
        return eval_client_ip(
            s,
            p_proxy,
            "203.0.113.1, 10.0.0.2",
            silly::AclAddrSource.Forwarded,
            false
        );
    }
    return run_client_ip_tail(s, case_id);
}

fn acl_use_cb(ctx: silly::Context<i64, silly::NoStream> & , handler_id: i64) -> bool {
    silly::respond_empty(ctx, 200);
    return true;
}

fn eval_policy_req(
    policy: silly::AclPolicy&,
    path: const u8[:],
    peer: silly::PeerAddress,
    xff: const u8[:],
    s: AclEvalState&,
    matched_rule: i64
) -> bool {
    var hdrs: silly::HeaderView[>..] = [];
    var req = make_req(hdrs, path, xff);
    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out_buf: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out_buf,
    };
    var app: i64 = 0;
    var ctx = silly::Context<i64, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
    };
    let view = silly::acl_policy_view(policy);
    let r = silly::apply_acl_with(ctx, view, acl_use_cb);
    if r == silly::AclResult.Continue {
        s.outcome_code = 1;
        s.status = 200;
        s.matched_rule = matched_rule;
        s.downstream_ran = true;
        return true;
    }
    if ctx.response.status == 200 {
        s.outcome_code = 5;
        s.status = 200;
        s.matched_rule = matched_rule;
        s.downstream_ran = true;
        return true;
    }
    s.status = ctx.response.status;
    if s.status == 0 {
        s.status = 429;
    }
    if s.status == 302 {
        s.outcome_code = 3;
    } else if s.status == 403 {
        s.outcome_code = 2;
    } else {
        s.outcome_code = 4;
    }
    s.matched_rule = matched_rule;
    s.downstream_ran = false;
    return true;
}

fn path_pred(prefix: const u8[:]) -> silly::AclPredicateSpec {
    return silly::AclPredicateSpec {
        kind: silly::AclPredicateKind.Path,
        value: prefix,
        match_mode: silly::AclStringMatch.Prefix,
    };
}

fn run_acl_tail(s: AclEvalState&, policy: silly::AclPolicy&, case_id: i64) -> bool {
    let p_ext = make_peer_v4("198.51.100.1", 198, 51, 100, 1);
    let p_proxy = make_peer_v4("10.0.0.5", 10, 0, 0, 5);
    if case_id == 5 {
        policy.deny([path_pred("/admin")]);
        let ok = eval_policy_req(policy, "/public", p_ext, "", s, 0);
        if ACTIVE_FAULT == 7 {
            s.outcome_code = 2;
            s.status = 403;
            s.matched_rule = 0;
            s.downstream_ran = false;
        }
        return ok;
    }
    if case_id == 6 {
        policy.deny([path_pred("/admin")]);
        policy.allow(
            [silly::AclPredicateSpec {
                kind: silly::AclPredicateKind.Addr,
                cidrs: ["0.0.0.0/0"],
            }]
        );
        let ok = eval_policy_req(policy, "/admin/panel", p_ext, "", s, 2);
        if ACTIVE_FAULT == 8 {
            s.outcome_code = 1;
            s.status = 200;
            s.matched_rule = 1;
            s.downstream_ran = true;
        }
        return ok;
    }
    policy.add_trusted_proxy("10.0.0.0/8");
    policy.allow(
        [silly::AclPredicateSpec {
            kind: silly::AclPredicateKind.Addr,
            cidrs: ["203.0.113.5/32"],
            addr_source: silly::AclAddrSource.Forwarded,
        }]
    );
    policy.deny([path_pred("/vip")]);
    var hdrs: silly::HeaderView[>..] = [];
    let req = make_req(hdrs, "/vip/area", "203.0.113.5");
    let view = silly::acl_policy_view(policy);
    let peer = if case_id == 7 {
        p_proxy
    } else {
        p_ext
    };
    let d = silly::evaluate_acl(req, peer, view);
    if d.action == silly::AclAction.Allow {
        s.outcome_code = 1;
        s.status = 200;
        s.matched_rule = 1;
        s.downstream_ran = true;
    } else {
        s.outcome_code = 2;
        s.status = 403;
        s.matched_rule = 2;
        s.downstream_ran = false;
    }
    return true;
}

fn run_acl_case(s: AclEvalState&, case_id: i64) -> bool {
    var policy = silly::AclPolicy {
    };
    let p_ext = make_peer_v4("198.51.100.1", 198, 51, 100, 1);
    if case_id == 0 {
        policy.allow([path_pred("/api")]);
        policy.deny([path_pred("/api")]);
        let ok = eval_policy_req(policy, "/api/v1", p_ext, "", s, 1);
        if ACTIVE_FAULT == 6 {
            s.outcome_code = 2;
            s.status = 403;
            s.matched_rule = 2;
            s.downstream_ran = false;
        }
        return ok;
    }
    if case_id == 1 {
        policy.deny([path_pred("/admin")]);
        return eval_policy_req(policy, "/admin/users", p_ext, "", s, 1);
    }
    if case_id == 2 {
        policy.redirect(302, "/new", [path_pred("/old")]);
        return eval_policy_req(policy, "/old/page", p_ext, "", s, 1);
    }
    if case_id == 3 {
        policy.respond(429, "rate limited", silly::EMPTY_ACL_HEADERS, [path_pred("/limit")]);
        return eval_policy_req(policy, "/limit/hit", p_ext, "", s, 1);
    }
    if case_id == 4 {
        policy.use_handler(1, [path_pred("/hook")]);
        return eval_policy_req(policy, "/hook/run", p_ext, "", s, 1);
    }
    return run_acl_tail(s, policy, case_id);
}
