// VirtualHostPlan Saul replay against silly::prepare.
namespace virtual_host_plans;

import saul from "../../../saul.goose";
import silly from "../../";

import.virtual_host_replay;

struct PlanFlags {
    conflict: bool = false,
    multi_def: bool = false,
    malformed: bool = false,
    unknown: bool = false,
    published: bool = false,
    error_code: i64 = 0,
}

fn plan_state_json(configured: bool, flags: PlanFlags) -> u8[>..] {
    return str("{\"configured\":", virtual_host_replay::bool_text(configured),
        ",\"has_conflict\":", virtual_host_replay::bool_text(flags.conflict),
        ",\"multiple_defaults\":", virtual_host_replay::bool_text(flags.multi_def),
        ",\"malformed_pattern\":", virtual_host_replay::bool_text(flags.malformed),
        ",\"unknown_scope\":", virtual_host_replay::bool_text(flags.unknown),
        ",\"published\":", virtual_host_replay::bool_text(flags.published),
        ",\"error_code\":", flags.error_code, "}");
}

fn replay_plan_case(bundle: i64, label: const u8[:],
    router: silly::Router<virtual_host_replay::TestAction>&,
    flags: PlanFlags, expected_error: silly::RouteError) {
    let replay = saul::replay_start(bundle, "VirtualHostPlan");
    assert(replay != 0);
    defer saul::replay_free(replay);

    let init_flags = PlanFlags {
    };
    virtual_host_replay::begin_init(replay, label, "[]", plan_state_json(false, init_flags));
    let cfg_args = str(virtual_host_replay::bool_text(flags.conflict), ",",
        virtual_host_replay::bool_text(flags.multi_def), ",",
        virtual_host_replay::bool_text(flags.malformed), ",",
        virtual_host_replay::bool_text(flags.unknown));
    virtual_host_replay::step_action(replay, label, "configure", cfg_args, plan_state_json(true, flags));

    let plan_action = if expected_error == silly::RouteError.None {
        "prepare"
    } else {
        "reject_preparation"
    };
    virtual_host_replay::begin_action(replay, label, plan_action, "");
    let plan = silly::prepare(router);
    if plan.issue.error != expected_error {
        print("production mismatch ", label, " expected error ", expected_error, " actual ", plan.issue.error);
        assert(false);
    }
    var done = flags;
    done.published = plan.issue.error == silly::RouteError.None;
    done.error_code = if done.published {
        0
    } else {
        1
    };
    virtual_host_replay::finish_action(replay, label, plan_state_json(true, done));
    print("plan case passed: ", label);
}

fn verify_vhost_plans_valid_and_conflict(bundle: i64) {
    var e1: silly::RouteEntry<virtual_host_replay::TestAction>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var r1 = silly::Router<virtual_host_replay::TestAction> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    r1.host("api") {
        api =>
        api.alias("api.example.com");
        api.get("/health", virtual_host_replay::TestAction.Health);
    };
    r1.host("web") {
        web =>
        web.alias("web.example.com");
        web.get("/health", virtual_host_replay::TestAction.Health);
    };
    r1.default_host("web");
    replay_plan_case(bundle, "valid_plan", r1, PlanFlags {
        }, silly::RouteError.None);

    var e2: silly::RouteEntry<virtual_host_replay::TestAction>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r2 = silly::Router<virtual_host_replay::TestAction> {
        entries: e2,
        segments: s2,
        bytes: b2,
        ..
    };
    r2.host("api") {
        api =>
        api.alias("api.example.com");
        api.get("/health", virtual_host_replay::TestAction.Health);
    };
    r2.host("web") {
        web =>
        web.alias("API.EXAMPLE.COM.");
        web.get("/health", virtual_host_replay::TestAction.Health);
    };
    replay_plan_case(bundle, "conflict_plan", r2, PlanFlags {
            conflict: true,
            ..
        }, silly::RouteError.DuplicateHost);
}

fn verify_vhost_plans_errors(bundle: i64) {
    var e3: silly::RouteEntry<virtual_host_replay::TestAction>[>..] = [];
    var s3: silly::RouteSegment[>..] = [];
    var b3: u8[>..] = [];
    var r3 = silly::Router<virtual_host_replay::TestAction> {
        entries: e3,
        segments: s3,
        bytes: b3,
        ..
    };
    r3.host("api") {
        api =>
        api.alias("api.example.com");
        api.get("/health", virtual_host_replay::TestAction.Health);
    };
    r3.host("web") {
        web =>
        web.alias("web.example.com");
        web.get("/health", virtual_host_replay::TestAction.Health);
    };
    r3.default_host("api");
    r3.default_host("web");
    replay_plan_case(bundle, "multiple_defaults_plan", r3, PlanFlags {
            multi_def: true,
            ..
        }, silly::RouteError.MultipleDefaults);

    var e4: silly::RouteEntry<virtual_host_replay::TestAction>[>..] = [];
    var s4: silly::RouteSegment[>..] = [];
    var b4: u8[>..] = [];
    var r4 = silly::Router<virtual_host_replay::TestAction> {
        entries: e4,
        segments: s4,
        bytes: b4,
        ..
    };
    r4.host("api") {
        api =>
        api.alias("*.*.example.com");
        api.get("/health", virtual_host_replay::TestAction.Health);
    };
    replay_plan_case(bundle, "malformed_pattern_plan", r4, PlanFlags {
            malformed: true,
            ..
        }, silly::RouteError.InvalidHost);

    var e5: silly::RouteEntry<virtual_host_replay::TestAction>[>..] = [];
    var s5: silly::RouteSegment[>..] = [];
    var b5: u8[>..] = [];
    var r5 = silly::Router<virtual_host_replay::TestAction> {
        entries: e5,
        segments: s5,
        bytes: b5,
        ..
    };
    r5.host("api") {
        api =>
        api.get("/health", virtual_host_replay::TestAction.Health);
    };
    r5.bind_host("nonexistent", "api.example.com");
    replay_plan_case(bundle, "unknown_scope_plan", r5, PlanFlags {
            unknown: true,
            ..
        }, silly::RouteError.UnknownHost);
}

fn verify_vhost_plans(bundle: i64) {
    verify_vhost_plans_valid_and_conflict(bundle);
    verify_vhost_plans_errors(bundle);
}
