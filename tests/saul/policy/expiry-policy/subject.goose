namespace expiry_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct ParseState {
    valid: bool = false,
    enabled: bool = false,
    seconds: i64 = 0,
}

struct DecisionState {
    cc_outcome: i64 = 0,
    published: bool = true,
    no_transform_preserved: bool = false,
}

struct ScopeState {
    effective_seconds: i64 = 0,
    enabled: bool = false,
    early_enabled: bool = false,
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn parse_snapshot(s: ParseState&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{\"valid\":",
        bstr(s.valid),
        ",\"enabled\":",
        bstr(s.enabled),
        ",\"seconds\":",
        s.seconds,
        "}}",
    );
}

fn decision_snapshot(s: DecisionState&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{\"cc_outcome\":",
        s.cc_outcome,
        ",\"published\":",
        bstr(s.published),
        ",\"no_transform_preserved\":",
        bstr(s.no_transform_preserved),
        "}}",
    );
}

fn scope_snapshot(s: ScopeState&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{\"effective_seconds\":",
        s.effective_seconds,
        ",\"enabled\":",
        bstr(s.enabled),
        ",\"early_enabled\":",
        bstr(s.early_enabled),
        "}}",
    );
}

fn case_spec(case_id: i64) -> const u8[:] {
    if case_id == 0 {
        return "OFF";
    }
    if case_id == 1 {
        return "0 seconds";
    }
    if case_id == 2 {
        return "1 second";
    }
    if case_id == 3 {
        return "1 minute";
    }
    if case_id == 4 {
        return "1 hour";
    }
    if case_id == 5 {
        return "1 day";
    }
    if case_id == 6 {
        return "1 month";
    }
    if case_id == 7 {
        return "1 year";
    }
    if case_id == 8 {
        return "-1 day";
    }
    if case_id == 9 {
        return "1 week";
    }
    if case_id == 10 {
        return "9223372036854775807 days";
    }
    return "1 day extra";
}

fn run_parse(s: ParseState&, case_id: i64) -> bool {
    if case_id < 0 || case_id > 11 {
        return false;
    }
    let policy, ok = silly::parse_expiry_spec(case_spec(case_id));
    s.valid = ok;
    s.enabled = if ok {
        policy.enabled
    } else {
        false
    };
    s.seconds = if ok {
        policy.max_age_seconds
    } else {
        0
    };
    if ACTIVE_FAULT == 1 && case_id == 6 {
        s.seconds = 2592001;
    }
    if ACTIVE_FAULT == 2 && case_id == 8 {
        s.valid = true;
        s.enabled = true;
        s.seconds = 86400;
    }
    return true;
}

fn first_cc_value(response: silly::Response&) -> const u8[:] {
    let head = silly::response_head_count(response);
    for i in head {
        let field = silly::header_view(response.header_fields, response.header_bytes, i);
        if silly::header_name_equal(field.name, "Cache-Control") {
            return field.value;
        }
    }
    return "";
}

fn seed_decision_response(response: silly::Response&, status: i64, cc_profile: i64) {
    assert(silly::begin_response(response, status as i32) == silly::ResponseError.None);
    if cc_profile == 1 {
        assert(silly::add_header(response, "Cache-Control", "public") == silly::ResponseError.None);
    } else if cc_profile == 2 {
        assert(silly::add_header(response, "Cache-Control", "no-transform") == silly::ResponseError.None);
    } else if cc_profile == 3 {
        assert(silly::add_header(response, "Cache-Control", "") == silly::ResponseError.None);
    } else if cc_profile == 4 {
        assert(silly::add_header(response, "Cache-Control", "public, max-age=3600") == silly::ResponseError.None);
    }
}

fn classify_decision_outcome(cc: const u8[:], cc_profile: i64, rewrite_op: i64) -> i64 {
    if rewrite_op == 1 {
        return if cc == "no-store" {
            4
        } else {
            1
        };
    }
    if rewrite_op == 2 {
        return if cc.len == 0 {
            5
        } else {
            1
        };
    }
    if cc.len == 0 {
        return 0;
    }
    if cc == "max-age=3600" {
        return 1;
    }
    if cc == "public, max-age=3600" && cc_profile == 4 {
        return 3;
    }
    return 2;
}

fn apply_decision_faults(s: DecisionState&, status: i64, cc_profile: i64, rewrite_op: i64) {
    if ACTIVE_FAULT == 3 && status == 404 {
        s.cc_outcome = 1;
    }
    if ACTIVE_FAULT == 4 && status == 304 {
        s.cc_outcome = 0;
    }
    if ACTIVE_FAULT == 5 && cc_profile == 4 {
        s.cc_outcome = 2;
    }
    if ACTIVE_FAULT == 6 && cc_profile == 2 {
        s.no_transform_preserved = false;
    }
    if ACTIVE_FAULT == 7 && rewrite_op == 1 {
        s.cc_outcome = 2;
    }
}

fn run_decision(
    s: DecisionState&,
    status: i64,
    cc_profile: i64,
    rewrite_op: i64,
    budget_tight: bool,
) -> bool {
    if cc_profile < 0 || cc_profile > 4 || rewrite_op < 0 || rewrite_op > 3 {
        return false;
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.expires_seconds(3600);
    if rewrite_op == 1 {
        router.rewrite_header(silly::HeaderRewrite.Set, "Cache-Control", "no-store");
    } else if rewrite_op == 2 {
        router.remove_header("Cache-Control");
    }
    router.get("/", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var limits = silly::Limits {
    };
    if budget_tight {
        limits.header_line_bytes_max = 26;
    }
    var response = silly::Response {
        limits: limits,
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        ..
    };
    seed_decision_response(response, status, cc_profile);

    let leaf = silly::header_rewrite_leaf(plan, 0, -1, "/");
    let prog = silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Final);
    let err = silly::apply_header_rewrite(response, prog);
    if err != silly::ResponseError.None {
        s.cc_outcome = 6;
        s.published = false;
        s.no_transform_preserved = false;
        return true;
    }
    s.published = true;
    s.no_transform_preserved = silly::response_has_no_transform(response);
    s.cc_outcome = classify_decision_outcome(first_cc_value(response), cc_profile, rewrite_op);
    apply_decision_faults(s, status, cc_profile, rewrite_op);
    return true;
}

fn parse_max_age_bytes(val: const u8[:]) -> i64 {
    if val.len <= 8 {
        return 0;
    }
    var acc: i64 = 0;
    for i in val.len - 8 {
        acc = acc * 10 + (val[8 + i] - '0');
    }
    return acc;
}

fn scope_target_path(target: i64) -> const u8[:] {
    if target == 0 {
        return "/";
    }
    if target == 1 {
        return "/host-like/h";
    }
    if target == 2 {
        return "/host-like/path/p";
    }
    if target == 3 {
        return "/off/x";
    }
    if target == 4 {
        return "/sibling/x";
    }
    return "/host-like/path/nested/n";
}

fn configure_scope_router(router: silly::Router<i64>&) {
    router.expires_spec("1 day");
    router.get("/", 1);
    router.scope("/host-like") {
        h => {
            h.expires_seconds(7200);
            h.get("/h", 2);
            h.scope("/path") {
                p => {
                    p.expires_seconds(300);
                    p.get("/p", 3);
                    p.scope("/nested") {
                        n => {
                            n.get("/n", 4);
                        }
                    }
                }
            }
        }
    }
    router.scope("/off") {
        o => {
            o.expires_off();
            o.get("/x", 5);
        }
    }
    router.scope("/sibling") {
        sb => {
            sb.get("/x", 6);
        }
    }
}

fn run_scope(s: ScopeState&, target: i64) -> bool {
    if target < 0 || target > 5 {
        return false;
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    configure_scope_router(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let leaf = silly::header_rewrite_leaf(plan, 0, -1, scope_target_path(target));
    let final_prog = silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Final);
    let early_prog = silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Early);
    s.early_enabled = early_prog.commands.len > 0 && early_prog.commands[0].operation == silly::HeaderRewrite.Expires;
    if final_prog.commands.len > 0 && final_prog.commands[0].operation == silly::HeaderRewrite.Expires {
        let cmd = final_prog.commands[0];
        let val = plan.bytes[cmd.value_start..cmd.value_start + cmd.value_bytes];
        s.enabled = true;
        s.effective_seconds = parse_max_age_bytes(val);
    } else {
        s.enabled = false;
        s.effective_seconds = 0;
    }
    if ACTIVE_FAULT == 8 && target == 4 {
        s.enabled = false;
        s.effective_seconds = 0;
    }
    return true;
}
