// JSON helpers and VirtualHostPlan / VirtualHostSelector Saul replays.
namespace virtual_host_replay;

import saul from "../../../saul.goose";
import silly from "../../";

import std;

enum TestAction {
    Health,
    Upload,
    Admin,
    Ipv6,
}

struct SelectorCase {
    label: const u8[:],
    listener: i64,
    raw_authority: const u8[:],
    port: i64,
    host_json: const u8[:],
    expected_scope: i64,
    reverse: bool,
}

fn bool_text(value: bool) -> const u8[:] {
    return if value {
        "true"
    } else {
        "false"
    };
}

fn variant_json(name: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[],\"$variant\":\"", name, "\"}");
}

fn option_nat_json(has_value: bool, value: i64) -> u8[>..] {
    if !has_value {
        return variant_json("none");
    }
    return str("{\"$args\":[", value, "],\"$variant\":\"some\"}");
}

fn option_raw_json(has_value: bool, inner: const u8[:]) -> u8[>..] {
    if !has_value {
        return variant_json("none");
    }
    return str("{\"$args\":[", inner, "],\"$variant\":\"some\"}");
}

fn canonical_dns_json(host_sym: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[", variant_json(host_sym), "],\"$variant\":\"dns\"}");
}

fn canonical_ip_json(ip_sym: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[", variant_json(ip_sym), "],\"$variant\":\"ip\"}");
}

fn pattern_exact_json(host_sym: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[", variant_json(host_sym), "],\"$variant\":\"exact\"}");
}

fn pattern_wildcard_json(suffix_sym: const u8[:], depth: i64) -> u8[>..] {
    return str("{\"$args\":[", variant_json(suffix_sym), ",", depth, "],\"$variant\":\"wildcard\"}");
}

fn pattern_ip_json(ip_sym: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[", variant_json(ip_sym), "],\"$variant\":\"ip_literal\"}");
}

fn binding_json(listener: i64, scope: i64, pattern: const u8[:], has_port: bool, port: i64) -> u8[>..] {
    return str("{\"$args\":[", listener, ",", scope, ",", pattern, ",",
        option_nat_json(has_port, port), "],\"$variant\":\"binding\"}");
}

fn assert_reply(label: const u8[:], reply: u8[>..]&, is_finish: bool) {
    if saul::reply_status(reply, is_finish) != 0 {
        print("model mismatch ", label, ": ", reply);
        assert(false);
    }
}

fn begin_init(replay: i64, label: const u8[:], args_json: const u8[:], state_json: const u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, args_json, reply));
    assert_reply(label, reply, false);
    reply.clear();
    let finish = str("{\"status\":\"accepted\",\"state\":", state_json, "}");
    assert(saul::replay_finish_init(replay, finish, reply));
    assert_reply(label, reply, true);
}

fn begin_action(replay: i64, label: const u8[:], action_name: const u8[:], args_json: const u8[:]) {
    var reply: u8[>..] = [];
    let action = str("{\"name\":\"", action_name, "\",\"args\":[", args_json, "]}");
    assert(saul::replay_begin_action(replay, action, reply));
    assert_reply(label, reply, false);
}

fn finish_action(replay: i64, label: const u8[:], state_json: const u8[:]) {
    var reply: u8[>..] = [];
    let finish = str("{\"status\":\"accepted\",\"state\":", state_json, "}");
    assert(saul::replay_finish_action(replay, finish, reply));
    assert_reply(label, reply, true);
}

fn step_action(replay: i64, label: const u8[:], action_name: const u8[:], args_json: const u8[:],
    state_json: const u8[:]) {
    begin_action(replay, label, action_name, args_json);
    finish_action(replay, label, state_json);
}

fn logical_scope_id(name: const u8[:]) -> i64 {
    if name == "api" {
        return 10;
    }
    if name == "a_api" {
        return 11;
    }
    if name == "web" {
        return 20;
    }
    if name == "admin" {
        return 30;
    }
    if name == "ipv6" {
        return 40;
    }
    return 0;
}

fn model_pattern_for_key(key: const u8[:], kind: silly::HostPatternKind) -> u8[>..] {
    if kind == silly::HostPatternKind.Exact {
        if key == "api.example.com" {
            return pattern_exact_json("h_api_example_com");
        }
        if key == "a.api.example.com" {
            return pattern_exact_json("h_a_api_example_com");
        }
        if key == "web.example.com" {
            return pattern_exact_json("h_web_example_com");
        }
        if key == "admin.internal" {
            return pattern_exact_json("h_admin_internal");
        }
        if key == "::1" || key == "[::1]" {
            return pattern_ip_json("ip_v6_loopback");
        }
        return pattern_exact_json("h_unknown");
    }
    if key == "api.example.com" {
        return pattern_wildcard_json("s_api_example_com", 3);
    }
    if key == "example.com" {
        return pattern_wildcard_json("s_example_com", 2);
    }
    return pattern_wildcard_json("s_other_com", 2);
}

fn observed_binding_json(plan: silly::RoutePlan<TestAction>, sel: silly::HostSelection) -> u8[>..] {
    if sel.status != silly::HostSelectStatus.MatchedBinding || sel.binding_id < 0 {
        return variant_json("none");
    }
    let b = plan.host_bindings[sel.binding_id];
    let scope_name = silly::host_scope_name(plan, b.scope);
    let logical_scope = logical_scope_id(scope_name);
    let key = plan.bytes[b.key_start..b.key_start + b.key_bytes];
    let pat = model_pattern_for_key(key, b.kind);
    return option_raw_json(true, binding_json(b.listener_id, logical_scope, pat, b.port >= 0, b.port));
}

fn selector_state_json(listener: i64, host_json: const u8[:], port: i64, best_json: const u8[:]) -> u8[>..] {
    return str("{\"req_listener\":", listener,
        ",\"req_host\":", host_json,
        ",\"req_port\":", port,
        ",\"best\":", best_json, "}");
}

fn candidate_json(idx: i64) -> u8[>..] {
    if idx == 0 {
        return binding_json(0, 10, pattern_exact_json("h_api_example_com"), false, 0);
    }
    if idx == 1 {
        return binding_json(0, 10, pattern_exact_json("h_api_example_com"), true, 8080);
    }
    if idx == 2 {
        return binding_json(0, 11, pattern_wildcard_json("s_api_example_com", 3), true, 8443);
    }
    if idx == 3 {
        return binding_json(0, 20, pattern_wildcard_json("s_example_com", 2), false, 0);
    }
    if idx == 4 {
        return binding_json(0, 20, pattern_exact_json("h_web_example_com"), true, 8080);
    }
    if idx == 5 {
        return binding_json(1, 30, pattern_exact_json("h_admin_internal"), false, 0);
    }
    return binding_json(0, 40, pattern_ip_json("ip_v6_loopback"), true, 8443);
}

fn bind_candidate(router: silly::Router<TestAction>&, idx: i64) {
    if idx == 0 {
        router.bind_host(0, "api", "api.example.com");
    } else if idx == 1 {
        router.bind_host(0, "api", "api.example.com:8080");
    } else if idx == 2 {
        router.bind_host(0, "a_api", "*.api.example.com:8443");
    } else if idx == 3 {
        router.bind_host(0, "web", "*.example.com");
    } else if idx == 4 {
        router.bind_host(0, "web", "web.example.com:8080");
    } else if idx == 5 {
        router.bind_host(1, "admin", "admin.internal");
    } else if idx == 6 {
        router.bind_host(0, "ipv6", "[::1]:8443");
    }
}

fn init_selector_router(router: silly::Router<TestAction>&, reverse: bool, count: i64) {
    router.host("api") {
        api => api.get("/health", TestAction.Health);
    };
    router.host("a_api") {
        a_api => a_api.get("/health", TestAction.Health);
    };
    router.host("web") {
        web => web.get("/health", TestAction.Health);
    };
    router.host("admin") {
        admin => admin.get("/admin", TestAction.Admin);
    };
    router.host("ipv6") {
        ipv6 => ipv6.get("/v6", TestAction.Ipv6);
    };
    for step in count {
        let idx = if reverse {
            6 - step
        } else {
            step
        };
        bind_candidate(router, idx);
    }
}

fn run_selector_case(bundle: i64, sc: SelectorCase) {
    let replay = saul::replay_start(bundle, "VirtualHostSelector");
    assert(replay != 0);
    defer saul::replay_free(replay);

    let init_args = str("[", sc.listener, ",", sc.host_json, ",", sc.port, "]");
    let init_state = selector_state_json(sc.listener, sc.host_json, sc.port, variant_json("none"));
    begin_init(replay, sc.label, init_args, init_state);

    var entries: silly::RouteEntry<TestAction>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];

    var final_scope: i64 = -1;
    for step in 7 {
        let idx = if sc.reverse {
            6 - step
        } else {
            step
        };
        begin_action(replay, sc.label, "step_candidate", candidate_json(idx));
        entries.clear();
        segments.clear();
        bytes.clear();
        var router = silly::Router<TestAction> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            ..
        };
        init_selector_router(router, sc.reverse, step + 1);
        let plan = silly::prepare(router);
        assert(plan.issue.error == silly::RouteError.None);
        let sel = silly::host_select(plan, silly::HostContext {
                listener_id: sc.listener,
                authority: sc.raw_authority,
                port: sc.port,
            });
        let best_json = observed_binding_json(plan, sel);
        let state = selector_state_json(sc.listener, sc.host_json, sc.port, best_json);
        finish_action(replay, sc.label, state);
        if step == 6 {
            final_scope = if sel.status == silly::HostSelectStatus.MatchedBinding {
                logical_scope_id(silly::host_scope_name(plan, sel.scope))
            } else {
                -1
            };
        }
    }
    if final_scope != sc.expected_scope {
        print("production mismatch ", sc.label, " expected scope ", sc.expected_scope, " actual ", final_scope);
        assert(false);
    }
    print("selector case passed: ", sc.label, " scope=", final_scope);
}

fn verify_vhost_selectors_exact(bundle: i64) {
    let h_api = canonical_dns_json("h_api_example_com");
    let h_web = canonical_dns_json("h_web_example_com");
    let cases: SelectorCase[3] = [
        SelectorCase {
            label: "exact_alias_8080_fwd",
            listener: 0,
            raw_authority: "API.EXAMPLE.COM.:8080",
            port: 8080,
            host_json: h_api,
            expected_scope: 10,
            reverse: false,
        },
        SelectorCase {
            label: "exact_alias_8080_rev",
            listener: 0,
            raw_authority: "API.EXAMPLE.COM.:8080",
            port: 8080,
            host_json: h_api,
            expected_scope: 10,
            reverse: true,
        },
        SelectorCase {
            label: "exact_web_8080",
            listener: 0,
            raw_authority: "web.example.com.:8080",
            port: 8080,
            host_json: h_web,
            expected_scope: 20,
            reverse: false,
        },
    ];
    for c in cases {
        run_selector_case(bundle, c);
    }
}

fn verify_vhost_selectors_isolation(bundle: i64) {
    let h_admin = canonical_dns_json("h_admin_internal");
    let h_unknown = canonical_dns_json("h_unknown");
    let h_ipv6 = canonical_ip_json("ip_v6_loopback");
    let cases: SelectorCase[4] = [
        SelectorCase {
            label: "listener1_admin",
            listener: 1,
            raw_authority: "admin.internal",
            port: 80,
            host_json: h_admin,
            expected_scope: 30,
            reverse: false,
        },
        SelectorCase {
            label: "listener0_admin_isolated",
            listener: 0,
            raw_authority: "admin.internal",
            port: 80,
            host_json: h_admin,
            expected_scope: -1,
            reverse: false,
        },
        SelectorCase {
            label: "ipv6_loopback_8443",
            listener: 0,
            raw_authority: "[::1]:8443",
            port: 8443,
            host_json: h_ipv6,
            expected_scope: 40,
            reverse: false,
        },
        SelectorCase {
            label: "unknown_host",
            listener: 0,
            raw_authority: "unknown.test",
            port: 80,
            host_json: h_unknown,
            expected_scope: -1,
            reverse: false,
        },
    ];
    for c in cases {
        run_selector_case(bundle, c);
    }
}

fn verify_vhost_selectors_wildcard(bundle: i64) {
    let h_api = canonical_dns_json("h_api_example_com");
    let h_a_api = canonical_dns_json("h_a_api_example_com");
    let cases: SelectorCase[4] = [
        SelectorCase {
            label: "exact_portless_beats_wildcard",
            listener: 0,
            raw_authority: "api.example.com:8443",
            port: 8443,
            host_json: h_api,
            expected_scope: 10,
            reverse: false,
        },
        SelectorCase {
            label: "nested_wildcard_8443_fwd",
            listener: 0,
            raw_authority: "a.api.example.com:8443",
            port: 8443,
            host_json: h_a_api,
            expected_scope: 11,
            reverse: false,
        },
        SelectorCase {
            label: "nested_wildcard_8443_rev",
            listener: 0,
            raw_authority: "a.api.example.com:8443",
            port: 8443,
            host_json: h_a_api,
            expected_scope: 11,
            reverse: true,
        },
        SelectorCase {
            label: "ineligible_port_falls_to_broad_wildcard",
            listener: 0,
            raw_authority: "a.api.example.com:8080",
            port: 8080,
            host_json: h_a_api,
            expected_scope: 20,
            reverse: false,
        },
    ];
    for c in cases {
        run_selector_case(bundle, c);
    }
}

fn verify_vhost_selectors(bundle: i64) {
    verify_vhost_selectors_exact(bundle);
    verify_vhost_selectors_isolation(bundle);
    verify_vhost_selectors_wildcard(bundle);
}
