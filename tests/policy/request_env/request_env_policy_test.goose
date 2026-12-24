import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn env_view_for(plan: silly::RoutePlan<i64>, scope: i64, route_id: i64,
    path: const u8[:]) -> silly::RequestEnvView {
        let leaf = silly::header_rewrite_leaf(plan, scope, route_id, path);
        if leaf < 0 || leaf >= plan.rewrite_selections.len {
            return silly::RequestEnvView {
            };
        }
        let span = plan.rewrite_selections[leaf].env;
        if span.count == 0 {
            return silly::RequestEnvView {
            };
        }
        return silly::RequestEnvView {
            commands: plan.rewrite_commands[span.start..span.start + span.count],
            bytes: plan.bytes,
        };
    }

fn check_validation() {
    assert(silly::valid_request_env_name("A"));
    assert(silly::valid_request_env_name("_"));
    assert(silly::valid_request_env_name("APP_ENV_1"));
    assert(silly::valid_request_env_name("mixedCase_09"));

    assert(!silly::valid_request_env_name(""));
    assert(!silly::valid_request_env_name("1ABC"));
    assert(!silly::valid_request_env_name("FOO=BAR"));
    assert(!silly::valid_request_env_name("FOO BAR"));
    assert(!silly::valid_request_env_name("FOO-BAR"));
    assert(!silly::valid_request_env_name("FOO\x00BAR"));
    assert(!silly::valid_request_env_name("FOO\n"));

    var long_name: u8[>..] = [];
    for _ in 256 {
        long_name.push('A');
    }
    assert(silly::valid_request_env_name(long_name[..]));
    long_name.push('B');
    assert(!silly::valid_request_env_name(long_name[..]));

    assert(silly::valid_request_env_value(""));
    assert(silly::valid_request_env_value("hello\tworld"));
    assert(silly::valid_request_env_value("a=b; c=d"));
    assert(!silly::valid_request_env_value("bad\x00val"));
    assert(!silly::valid_request_env_value("bad\nval"));
    assert(!silly::valid_request_env_value("bad\rval"));
    assert(!silly::valid_request_env_value("bad\x7fval"));

    var long_val: u8[>..] = [];
    for _ in 4096 {
        long_val.push('x');
    }
    assert(silly::valid_request_env_value(long_val[..]));
    long_val.push('y');
    assert(!silly::valid_request_env_value(long_val[..]));
}

fn register_scoping_routes(router: silly::Router<i64>&) {
    router.setenv("GLOBAL_KEY", "g1");
    router.setenv("SHARED", "from_global");
    router.setenv("EMPTY_VAR", "");
    router.setenv("CaseKey", "UPPER");
    router.setenv("casekey", "lower");
    router.get("/root", 1);

    router.host("a.example.test") {
        h => {
            h.setenv("SHARED", "from_host_a");
            h.setenv("HOST_ONLY", "ha");
            h.get("/plain", 2);

            h.scope("/unset") {
                u => {
                    u.unsetenv("SHARED");
                    u.get("/page", 3);
                    u.scope("/reset") {
                        r => {
                            r.setenv("SHARED", "from_grandchild");
                            r.get("/page", 4);
                        }
                    };
                }
            };

            h.scope("/sibling") {
                s => {
                    s.get("/page", 5);
                }
            };

            h.scope("/order") {
                o => {
                    o.setenv("FLIP", "first");
                    o.unsetenv("FLIP");
                    o.unsetenv("REBORN");
                    o.setenv("REBORN", "alive");
                    o.setenv("REBORN", "deduped");
                    o.get("/page", 6);
                }
            };
        }
    };
}

fn check_scoping_and_sharing() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    register_scoping_routes(router);

    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let root_env = env_view_for(plan, 0, 0, "/root");
    assert(silly::request_env_count(root_env) == 5);
    let g_empty = silly::request_env_get(root_env, "EMPTY_VAR");
    assert(g_empty.present);
    assert(g_empty.value == "");
    assert(!silly::request_env_get(root_env, "MISSING").present);
    assert(silly::request_env_get(root_env, "CaseKey").value == "UPPER");
    assert(silly::request_env_get(root_env, "casekey").value == "lower");

    let host_env = env_view_for(plan, 1, 1, "/plain");
    assert(silly::request_env_get(host_env, "SHARED").value == "from_host_a");
    assert(silly::request_env_get(host_env, "HOST_ONLY").value == "ha");

    let unset_env = env_view_for(plan, 1, 2, "/unset/page");
    assert(!silly::request_env_get(unset_env, "SHARED").present);
    assert(silly::request_env_get(unset_env, "GLOBAL_KEY").value == "g1");

    let reset_env = env_view_for(plan, 1, 3, "/unset/reset/page");
    assert(silly::request_env_get(reset_env, "SHARED").value == "from_grandchild");

    let sib_leaf = silly::header_rewrite_leaf(plan, 1, 4, "/sibling/page");
    let host_leaf = silly::header_rewrite_leaf(plan, 1, 1, "/plain");
    assert(plan.rewrite_selections[sib_leaf].env.start == plan.rewrite_selections[host_leaf].env.start);
    assert(plan.rewrite_selections[sib_leaf].env.count == plan.rewrite_selections[host_leaf].env.count);

    let order_env = env_view_for(plan, 1, 5, "/order/page");
    assert(!silly::request_env_get(order_env, "FLIP").present);
    assert(silly::request_env_get(order_env, "REBORN").value == "deduped");
    assert(silly::request_env_count(order_env) == 7);
}

fn check_budgets_and_coexistence() {
    var e_entries: silly::RouteEntry<i64>[>..] = [];
    var e_segments: silly::RouteSegment[>..] = [];
    var e_bytes: u8[>..] = [];
    var empty_router = silly::Router<i64> {
        entries: e_entries,
        segments: e_segments,
        bytes: e_bytes,
        ..
    };
    empty_router.get("/none", 1);
    let empty_plan = silly::prepare(empty_router);
    assert(empty_plan.issue.error == silly::RouteError.None);
    assert(empty_plan.rewrite_selections.len == 0);

    var o_entries: silly::RouteEntry<i64>[>..] = [];
    var o_segments: silly::RouteSegment[>..] = [];
    var o_bytes: u8[>..] = [];
    var over_router = silly::Router<i64> {
        entries: o_entries,
        segments: o_segments,
        bytes: o_bytes,
        ..
    };
    for index in 65 {
        var name: u8[>..] = [];
        name.append("K_");
        let tens: u8 = '0' + ((index / 10) as u8);
        let ones: u8 = '0' + ((index % 10) as u8);
        name.push(tens);
        name.push(ones);
        over_router.setenv(name[..], "v");
    }
    over_router.get("/over", 1);
    let over_plan = silly::prepare(over_router);
    assert(over_plan.issue.error == silly::RouteError.PolicyLimit);

    var c_entries: silly::RouteEntry<i64>[>..] = [];
    var c_segments: silly::RouteSegment[>..] = [];
    var c_bytes: u8[>..] = [];
    var coex = silly::Router<i64> {
        entries: c_entries,
        segments: c_segments,
        bytes: c_bytes,
        ..
    };
    coex.setenv("APP_ENV", "prod");
    coex.rewrite_header(silly::HeaderRewrite.Set, "X-Test", "ok");
    coex.expires_seconds(60);
    coex.get("/coex", 1);
    let coex_plan = silly::prepare(coex);
    assert(coex_plan.issue.error == silly::RouteError.None);
    let leaf = silly::header_rewrite_leaf(coex_plan, 0, 0, "/coex");
    let prog = silly::header_rewrite_program(coex_plan, leaf, silly::HeaderRewritePhase.Final);
    assert(prog.commands.len == 2);
    let env = env_view_for(coex_plan, 0, 0, "/coex");
    assert(silly::request_env_count(env) == 1);
    assert(silly::request_env_get(env, "APP_ENV").value == "prod");
}

fn main() {
    check_validation();
    check_scoping_and_sharing();
    check_budgets_and_coexistence();
    print("request env policy tests passed\n");
}
