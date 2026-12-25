namespace reproxy_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct ConfigState {
    valid: bool = false,
    result_code: i64 = 0,
    error_code: i64 = 0,
}

struct HeaderState {
    method_code: i64 = 1,
    body_preserved: bool = false,
    reproxy_stripped: bool = true,
    cookie_count: i64 = 0,
}

struct DelegationState {
    delegations: i64 = 0,
    budget: i64 = 5,
    status_code: i64 = 200,
    active_slots: i64 = 0,
}

fn scope_on(s: silly::Router<i64>&) {
    s.reproxy(true);
    s.get("/leaf", 3);
}

fn host_off(h: silly::Router<i64>&) {
    h.reproxy(false);
    h.get("/off", 2);
    silly::scope(h, "/on", scope_on);
}

fn sub_delegations(s: silly::Router<i64>&) {
    s.max_delegations(3);
}

fn run_config(s: ConfigState&, case_id: i64) -> bool {
    if case_id < 0 || case_id > 7 {
        return false;
    }
    if case_id == 0 {
        var e: silly::RouteEntry<i64>[>..] = [];
        var seg: silly::RouteSegment[>..] = [];
        var b: u8[>..] = [];
        var r = silly::Router<i64> {
            entries: e,
            segments: seg,
            bytes: b,
            ..
        };
        r.get("/a", 1);
        let plan = silly::prepare(r);
        let ok = !silly::plan_reproxy_enabled(plan) && silly::plan_max_delegations(plan) == 5;
        s = ConfigState {
            valid: ok,
            result_code: silly::plan_max_delegations(plan),
            error_code: 0,
        };
        return true;
    }
    if case_id == 1 {
        var e: silly::RouteEntry<i64>[>..] = [];
        var seg: silly::RouteSegment[>..] = [];
        var b: u8[>..] = [];
        var r = silly::Router<i64> {
            entries: e,
            segments: seg,
            bytes: b,
            ..
        };
        r.reproxy(true);
        r.get("/root", 1);
        silly::host(r, "h1.example", host_off);
        let plan = silly::prepare(r);
        let leaf_on = silly::header_rewrite_leaf(plan, 1, 2, "/on/leaf");
        let leaf_off = silly::header_rewrite_leaf(plan, 1, 1, "/off");
        var child_wins = silly::reproxy_enabled_for_leaf(plan, leaf_on)
            && !silly::reproxy_enabled_for_leaf(plan, leaf_off);
        if ACTIVE_FAULT == 2 {
            child_wins = false;
        }
        s = ConfigState {
            valid: child_wins,
            result_code: if child_wins {
                1
            } else {
                0
            },
            error_code: 0,
        };
        return true;
    }
    if case_id == 2 {
        var e: silly::RouteEntry<i64>[>..] = [];
        var seg: silly::RouteSegment[>..] = [];
        var b: u8[>..] = [];
        var r = silly::Router<i64> {
            entries: e,
            segments: seg,
            bytes: b,
            ..
        };
        r.max_delegations(65);
        var rejected = r.issue.error == silly::RouteError.InvalidPolicy;
        if ACTIVE_FAULT == 1 {
            rejected = false;
        }
        s = ConfigState {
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
    if case_id == 3 {
        var e: silly::RouteEntry<i64>[>..] = [];
        var seg: silly::RouteSegment[>..] = [];
        var b: u8[>..] = [];
        var r = silly::Router<i64> {
            entries: e,
            segments: seg,
            bytes: b,
            ..
        };
        silly::scope(r, "/sub", sub_delegations);
        let rejected = r.issue.error == silly::RouteError.InvalidPolicy;
        s = ConfigState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                2
            } else {
                0
            },
        };
        return true;
    }
    if case_id == 4 {
        let rejected = !silly::valid_reproxy_url("/bad\r\nX: 1") && !silly::valid_reproxy_url("/bad#f");
        s = ConfigState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                3
            } else {
                0
            },
        };
        return true;
    }
    if case_id == 5 {
        var rejected = !silly::valid_reproxy_url("file:///etc/passwd")
            && !silly::valid_reproxy_url("http://*.example.com/x");
        if ACTIVE_FAULT == 3 {
            rejected = false;
        }
        s = ConfigState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                4
            } else {
                0
            },
        };
        return true;
    }
    var e: silly::RouteEntry<i64>[>..] = [];
    var seg: silly::RouteSegment[>..] = [];
    var b: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: e,
        segments: seg,
        bytes: b,
        ..
    };
    r.reproxy(true);
    r.get("/dest", 1);
    let plan = silly::prepare(r);
    var out = silly::ReproxyTarget {
    };
    let target_url = if case_id == 6 {
        "/dest"
    } else {
        "http://127.0.0.1:9999/remote"
    };
    let ok = silly::resolve_reproxy_target(plan, silly::ReproxyTargetInput {
        url: target_url,
        orig_scope: 0,
        orig_status: 200,
        orig_method: "GET",
        orig_host: silly::HostContext {
            authority: "localhost",
        },
        is_tls: false,
    }, out);
    let code = if out.kind == silly::ReproxyTargetKind.Internal {
        2
    } else if out.kind == silly::ReproxyTargetKind.Remote {
        3
    } else {
        0
    };
    s = ConfigState {
        valid: ok,
        result_code: code,
        error_code: 0,
    };
    return true;
}

fn method_to_code(m: const u8[:]) -> i64 {
    if m == "GET" {
        return 1;
    }
    if m == "POST" {
        return 2;
    }
    if m == "PUT" {
        return 3;
    }
    if m == "HEAD" {
        return 4;
    }
    return 1;
}

fn run_headers(s: HeaderState&, case_id: i64) -> bool {
    if case_id < 0 || case_id > 5 {
        return false;
    }
    var e: silly::RouteEntry<i64>[>..] = [];
    var seg: silly::RouteSegment[>..] = [];
    var b: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: e,
        segments: seg,
        bytes: b,
        ..
    };
    r.reproxy(true);
    r.get("/dest", 1);
    r.post("/dest", 2);
    r.put("/dest", 3);
    r.head("/dest", 4);
    let plan = silly::prepare(r);

    if case_id == 5 {
        var f1: silly::HeaderField[>..] = [];
        var hb1: u8[>..] = [];
        var o1: u8[>..] = [];
        var r1 = silly::Response {
            limits: silly::Limits {
            },
            phase: silly::ResponsePhase.Prepared,
            header_fields: f1,
            header_bytes: hb1,
            output: o1,
            ..
        };
        silly::add_header(r1, "X-Reproxy-URL", "/dest");
        silly::add_header(r1, "Set-Cookie", "a=1");
        var slot = silly::ReproxySlot {
        };
        if ACTIVE_FAULT != 7 {
            silly::snapshot_reproxy_set_cookies(slot, r1);
        }
        var ubuf: u8[silly::REPROXY_URL_BYTES_MAX] = [0; silly::REPROXY_URL_BYTES_MAX];
        var ulen: i64 = 0;
        var stripped = silly::find_and_strip_reproxy_url(r1, ubuf, ulen);
        if ACTIVE_FAULT == 6 {
            stripped = false;
        }
        var f2: silly::HeaderField[>..] = [];
        var hb2: u8[>..] = [];
        var o2: u8[>..] = [];
        var r2 = silly::Response {
            limits: silly::Limits {
            },
            phase: silly::ResponsePhase.Prepared,
            header_fields: f2,
            header_bytes: hb2,
            output: o2,
            ..
        };
        silly::add_header(r2, "Set-Cookie", "b=2");
        silly::merge_reproxy_set_cookies(slot, r2);
        s = HeaderState {
            method_code: 1,
            body_preserved: false,
            reproxy_stripped: stripped,
            cookie_count: r2.header_fields.len,
        };
        return true;
    }

    let orig_status: i32 = if case_id == 0 {
        200
    } else if case_id == 1 {
        302
    } else if case_id == 2 {
        307
    } else if case_id == 3 {
        308
    } else {
        200
    };
    let orig_method = if case_id == 3 {
        "PUT"
    } else if case_id == 4 {
        "HEAD"
    } else {
        "POST"
    };
    var out = silly::ReproxyTarget {
    };
    let _ = silly::resolve_reproxy_target(plan, silly::ReproxyTargetInput {
        url: "/dest",
        orig_scope: 0,
        orig_status: orig_status,
        orig_method: orig_method,
        orig_host: silly::HostContext {
            authority: "localhost",
        },
        is_tls: false,
    }, out);
    var mcode = method_to_code(out.method_buf[..out.method_len]);
    var preserved = out.preserve_body;
    if ACTIVE_FAULT == 4 && case_id == 2 {
        mcode = 1;
        preserved = false;
    }
    if ACTIVE_FAULT == 5 && case_id == 0 {
        mcode = 2;
        preserved = true;
    }
    s = HeaderState {
        method_code: mcode,
        body_preserved: preserved,
        reproxy_stripped: true,
        cookie_count: 0,
    };
    return true;
}

fn run_delegation(s: DelegationState&, case_id: i64) -> bool {
    if case_id < 0 || case_id > 5 {
        return false;
    }
    var pool: silly::ReproxySlot[silly::REPROXY_POOL_MAX] = [silly::ReproxySlot {
    }; silly::REPROXY_POOL_MAX];
    var active: i64 = 0;
    let idx = silly::reproxy_pool_acquire(pool, active, 1, -1);
    assert(idx >= 0);

    var budget: i64 = 5;
    var hops: i64 = 1;
    var status: i64 = 200;
    if case_id == 0 {
        budget = 0;
        hops = 1;
        status = if hops > budget {
            502
        } else {
            200
        };
    } else if case_id == 1 {
        budget = 5;
        hops = 6;
        status = if hops > budget {
            502
        } else {
            200
        };
    } else if case_id == 2 {
        budget = 3;
        hops = 3;
        status = if hops > budget {
            502
        } else {
            200
        };
    } else if case_id == 3 {
        budget = 3;
        hops = 4;
        status = if hops > budget && ACTIVE_FAULT != 8 {
            502
        } else {
            200
        };
    } else if case_id == 4 {
        budget = 5;
        hops = 1;
        status = if !silly::valid_reproxy_url("file:///etc/passwd") {
            502
        } else {
            200
        };
    } else {
        budget = 5;
        hops = 2;
        status = 200;
    }
    silly::reproxy_pool_release(pool, active, 1, -1);
    s = DelegationState {
        delegations: hops,
        budget: budget,
        status_code: status,
        active_slots: active,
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

fn config_snapshot(s: ConfigState, ok: bool) -> u8[>..] {
    if !ok {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"valid\":", bstr(s.valid),
        ",\"result_code\":", s.result_code, ",\"error_code\":", s.error_code, "}}");
}

fn header_snapshot(s: HeaderState, ok: bool) -> u8[>..] {
    if !ok {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"method_code\":", s.method_code,
        ",\"body_preserved\":", bstr(s.body_preserved),
        ",\"reproxy_stripped\":", bstr(s.reproxy_stripped),
        ",\"cookie_count\":", s.cookie_count, "}}");
}

fn delegation_snapshot(s: DelegationState, ok: bool) -> u8[>..] {
    if !ok {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"delegations\":", s.delegations,
        ",\"budget\":", s.budget, ",\"status_code\":", s.status_code,
        ",\"active_slots\":", s.active_slots, "}}");
}
