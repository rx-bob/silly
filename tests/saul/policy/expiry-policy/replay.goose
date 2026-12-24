import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import os;
import std;

import .subject;

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish_snap(replay: i64, name: u8[:], snap: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("expiry replay mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_machine(bundle: i64, machine: u8[:], init_snap: u8[:]) -> i64 {
    let replay = saul::replay_start(bundle, machine);
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, init_snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", machine, " ", reply, "\n");
        assert(false);
    }
    return replay;
}

fn replay_parse(bundle: i64) {
    var s = expiry_subject::ParseState {
    };
    let replay = start_machine(bundle, "ExpiryParse", expiry_subject::parse_snapshot(s, true));
    for id in 12 {
        let input = str("{\"name\":\"parse_case\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = expiry_subject::run_parse(s, id);
        finish_snap(replay, "parse_case", expiry_subject::parse_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn step_decision(
    replay: i64,
    s: expiry_subject::DecisionState&,
    status: i64,
    cc_profile: i64,
    rewrite_op: i64,
    budget_tight: bool,
) {
    let input = str(
        "{\"name\":\"eval_case\",\"args\":[",
        status,
        ",",
        cc_profile,
        ",",
        rewrite_op,
        ",",
        expiry_subject::bstr(budget_tight),
        "]}",
    );
    begin(replay, input);
    let ok = expiry_subject::run_decision(s, status, cc_profile, rewrite_op, budget_tight);
    finish_snap(replay, "eval_case", expiry_subject::decision_snapshot(s, ok));
}

fn replay_decision(bundle: i64) {
    var s = expiry_subject::DecisionState {
    };
    let replay = start_machine(bundle, "ExpiryDecision", expiry_subject::decision_snapshot(s, true));
    step_decision(replay, s, 200, 0, 0, false);
    step_decision(replay, s, 201, 0, 0, false);
    step_decision(replay, s, 204, 0, 0, false);
    step_decision(replay, s, 206, 0, 0, false);
    step_decision(replay, s, 301, 0, 0, false);
    step_decision(replay, s, 302, 0, 0, false);
    step_decision(replay, s, 303, 0, 0, false);
    step_decision(replay, s, 304, 0, 0, false);
    step_decision(replay, s, 307, 0, 0, false);
    step_decision(replay, s, 404, 0, 0, false);
    step_decision(replay, s, 500, 0, 0, false);
    step_decision(replay, s, 200, 1, 0, false);
    step_decision(replay, s, 200, 2, 0, false);
    step_decision(replay, s, 200, 3, 0, false);
    step_decision(replay, s, 200, 4, 0, false);
    step_decision(replay, s, 200, 0, 1, false);
    step_decision(replay, s, 200, 0, 2, false);
    step_decision(replay, s, 200, 1, 0, true);
    saul::replay_free(replay);
}

fn replay_scopes(bundle: i64) {
    var s = expiry_subject::ScopeState {
    };
    let replay = start_machine(bundle, "ExpiryScopes", expiry_subject::scope_snapshot(s, true));
    for target in 6 {
        let input = str("{\"name\":\"resolve_scope\",\"args\":[", target, "]}");
        begin(replay, input);
        let ok = expiry_subject::run_scope(s, target);
        finish_snap(replay, "resolve_scope", expiry_subject::scope_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/policy/expiry-policy/ExpiryPolicy.laws.saul", laws));
    assert(read_file("proofs/policy/expiry-policy/ExpiryPolicy.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ExpiryParse",
        laws_name: "policy/expiry-policy/ExpiryPolicy.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "policy/expiry-policy/ExpiryPolicy.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_parse(bundle);
    replay_decision(bundle);
    replay_scopes(bundle);
    print("expiry policy replay passed");
}
