namespace internal_redirect_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct SubState {
    valid: bool = false,
    result_code: i64 = 0,
    error_code: i64 = 0,
}

struct BudgetState {
    hops: i64 = 0,
    budget: i64 = 5,
    status_code: i64 = 200,
    history_count: i64 = 0,
    history_dropped: i64 = 0,
    terminal: bool = false,
}

struct PolicyState {
    method_code: i64 = 0,
    policy_code: i64 = 0,
}

fn setup_wc_host(r: silly::Router<i64>&) {
    r.redirect("/old", "https://*.new.example.com/");
    r.redirect("/hostonly", "https://target.example.com");
    r.redirect("/q", "https://target.example.com/dest?k=1");
}

fn setup_exact_host(r: silly::Router<i64>&) {
    r.redirect("/lit", "https://example.com/*/");
}

fn check_sub_case(plan: silly::RoutePlan<i64>, sel: silly::HostSelection, dest: const u8[:],
    raw: const u8[:], auth: const u8[:], expected: const u8[:]) -> bool {
        var out: u8[1024] = [0; 1024];
        var suffix_start: i64 = 4;
        if raw == "/hostonly/bar" {
            suffix_start = 9;
        } else if raw == "/q/item?m=2" {
            suffix_start = 2;
        }
        let n = silly::substitute_redirect_target(plan, silly::RedirectSubInput {
            dest_url: dest,
            parsed_dest: silly::parse_redirect_url(dest),
            raw_target: raw,
            raw_suffix_start: suffix_start,
            authority: auth,
            host_selection: sel,
        }, out);
        return n > 0 && out[..n] == expected;
    }

fn run_sub_invalid(s: SubState&, case_id: i64) -> bool {
    if case_id == 5 {
        let rejected = !silly::parse_redirect_url("/bad\r\nX: 1").valid && ACTIVE_FAULT != 4;
        s = SubState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                1
            } else {
                0
            },
        };
        return true;
    }
    let ok_status = silly::valid_redirect_status(200);
    s = SubState {
        valid: ok_status,
        result_code: 0,
        error_code: if !ok_status {
            2
        } else {
            0
        },
    };
    return true;
}

fn run_sub(s: SubState&, case_id: i64) -> bool {
    if case_id >= 5 {
        return run_sub_invalid(s, case_id);
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    silly::host(router, "wc", setup_wc_host);
    router.bind_host("wc", "*.example.com");
    silly::host(router, "ex", setup_exact_host);
    router.bind_host("ex", "exact.example.com");
    let plan = silly::prepare(router);
    let wc_sel = silly::host_select(plan, silly::HostContext {
        authority: "foo.example.com",
        port: 80,
    });
    let ex_sel = silly::host_select(plan, silly::HostContext {
        authority: "exact.example.com",
        port: 80,
    });
    var ok = false;
    if case_id == 0 {
        ok = check_sub_case(plan, ex_sel, "/new/", "/old/a", "exact.example.com", "/new/a") && ACTIVE_FAULT != 1;
    } else if case_id == 1 {
        ok = check_sub_case(plan, wc_sel, "https://target.example.com", "/hostonly/bar",
            "foo.example.com", "https://target.example.com/bar");
    } else if case_id == 2 {
        ok = check_sub_case(plan, wc_sel, "https://target.example.com/dest?k=1", "/q/item?m=2",
            "foo.example.com", "https://target.example.com/dest/item?k=1&m=2") && ACTIVE_FAULT != 2;
    } else if case_id == 3 {
        ok = check_sub_case(plan, wc_sel, "https://*.new.example.com/", "/old/x",
            "foo.example.com", "https://foo.new.example.com/x") && ACTIVE_FAULT != 3;
    } else {
        ok = check_sub_case(plan, ex_sel, "https://example.com/*/", "/lit/x",
            "exact.example.com", "https://example.com/*/x");
    }
    s = SubState {
        valid: ok,
        result_code: if ok {
            case_id + 1
        } else {
            0
        },
        error_code: 0,
    };
    return true;
}

fn run_budget_external(s: BudgetState&) -> bool {
    var entries2: silly::RouteEntry<i64>[>..] = [];
    var segments2: silly::RouteSegment[>..] = [];
    var bytes2: u8[>..] = [];
    var router2 = silly::Router<i64> {
        entries: entries2,
        segments: segments2,
        bytes: bytes2,
    };
    router2.max_reprocesses(3);
    router2.internal_redirect("/ext", "https://unconfigured.invalid/x", 302);
    let plan2 = silly::prepare(router2);
    s = BudgetState {
        hops: 0,
        budget: 3,
        status_code: if plan2.issue.error != silly::RouteError.None {
            502
        } else {
            200
        },
        history_count: 1,
        history_dropped: 0,
        terminal: true,
    };
    return true;
}

fn run_budget_zero(s: BudgetState&) -> bool {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    router.max_reprocesses(0);
    router.internal_redirect("/a", "/b", 302);
    router.get("/b", 1);
    let plan = silly::prepare(router);
    var res = silly::RedirectResolved {
    };
    silly::resolve_redirect_chain(plan, silly::RedirectChainInput {
        method: "GET",
        target: "/a",
        ..
    }, res);
    let status: i64 = if ACTIVE_FAULT == 6 {
        200
    } else {
        res.http_status
    };
    s = BudgetState {
        hops: res.hops,
        budget: 0,
        status_code: status,
        history_count: res.history.count,
        history_dropped: res.history.dropped,
        terminal: true,
    };
    return true;
}

fn run_budget(s: BudgetState&, case_id: i64) -> bool {
    if case_id == 0 {
        return run_budget_zero(s);
    }
    if case_id == 3 {
        return run_budget_external(s);
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    router.max_reprocesses(3);
    router.internal_redirect("/a", "/b", 302);
    router.internal_redirect("/b", "/c", 307);
    router.get("/c", 1);
    router.internal_redirect("/l1", "/l2", 302);
    router.internal_redirect("/l2", "/l1", 302);
    let plan = silly::prepare(router);
    var res = silly::RedirectResolved {
    };
    if case_id == 1 {
        silly::resolve_redirect_chain(plan, silly::RedirectChainInput {
            method: "GET",
            target: "/a",
            ..
        }, res);
        s = BudgetState {
            hops: res.hops,
            budget: 3,
            status_code: if res.status == silly::RedirectStatus.Internal {
                200
            } else {
                502
            },
            history_count: res.history.count,
            history_dropped: res.history.dropped,
            terminal: true,
        };
        return true;
    }
    silly::resolve_redirect_chain(plan, silly::RedirectChainInput {
        method: "GET",
        target: "/l1",
        ..
    }, res);
    let hops = if ACTIVE_FAULT == 5 {
        res.hops + 1
    } else {
        res.hops
    };
    s = BudgetState {
        hops: hops,
        budget: 3,
        status_code: res.http_status,
        history_count: res.history.count,
        history_dropped: res.history.dropped,
        terminal: true,
    };
    return true;
}

fn method_to_code(m: const u8[:]) -> i64 {
    if m == "GET" {
        return 0;
    }
    if m == "HEAD" {
        return 1;
    }
    if m == "POST" {
        return 2;
    }
    return 3;
}

fn run_policy(s: PolicyState&, case_id: i64) -> bool {
    let pol: i64 = if ACTIVE_FAULT == 8 {
        1
    } else {
        2
    };
    if case_id == 0 {
        let m = silly::redirect_effective_method(302, "HEAD");
        s = PolicyState {
            method_code: method_to_code(m),
            policy_code: pol,
        };
        return true;
    }
    if case_id == 1 {
        let m = silly::redirect_effective_method(302, "POST");
        let mc = if ACTIVE_FAULT == 7 {
            2
        } else {
            method_to_code(m)
        };
        s = PolicyState {
            method_code: mc,
            policy_code: pol,
        };
        return true;
    }
    if case_id == 2 {
        let m = silly::redirect_effective_method(307, "POST");
        s = PolicyState {
            method_code: method_to_code(m),
            policy_code: pol,
        };
        return true;
    }
    s = PolicyState {
        method_code: 0,
        policy_code: pol,
    };
    return true;
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn sub_snapshot(s: SubState, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"valid\":", bstr(s.valid),
        ",\"result_code\":", s.result_code, ",\"error_code\":", s.error_code, "}}");
}

fn budget_snapshot(s: BudgetState, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"hops\":", s.hops, ",\"budget\":", s.budget,
        ",\"status_code\":", s.status_code, ",\"history_count\":", s.history_count,
        ",\"history_dropped\":", s.history_dropped, ",\"terminal\":", bstr(s.terminal), "}}");
}

fn policy_snapshot(s: PolicyState, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"method_code\":", s.method_code,
        ",\"policy_code\":", s.policy_code, "}}");
}
