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
        print("internal-redirect replay mismatch: ", name, " ", reply, "\n");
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

fn replay_sub(bundle: i64) {
    var s = internal_redirect_subject::SubState {
    };
    let replay = start_machine(bundle, "RedirectSubstitute",
        internal_redirect_subject::sub_snapshot(s, true));
    for id in 7 {
        let input = str("{\"name\":\"check_sub\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = internal_redirect_subject::run_sub(s, id);
        finish_snap(replay, "check_sub", internal_redirect_subject::sub_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_budget(bundle: i64) {
    var s = internal_redirect_subject::BudgetState {
    };
    let replay = start_machine(bundle, "InternalRedirectBudget",
        internal_redirect_subject::budget_snapshot(s, true));
    for id in 4 {
        let input = str("{\"name\":\"check_budget\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = internal_redirect_subject::run_budget(s, id);
        finish_snap(replay, "check_budget", internal_redirect_subject::budget_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_policy(bundle: i64) {
    var s = internal_redirect_subject::PolicyState {
    };
    let replay = start_machine(bundle, "RedirectPolicyMethod",
        internal_redirect_subject::policy_snapshot(s, true));
    for id in 4 {
        let input = str("{\"name\":\"check_policy\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = internal_redirect_subject::run_policy(s, id);
        finish_snap(replay, "check_policy", internal_redirect_subject::policy_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/routing/internal-redirect/InternalRedirect.laws.saul", laws));
    assert(read_file("proofs/routing/internal-redirect/InternalRedirect.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "RedirectSubstitute",
        laws_name: "routing/internal-redirect/InternalRedirect.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "routing/internal-redirect/InternalRedirect.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_sub(bundle);
    replay_budget(bundle);
    replay_policy(bundle);
    print("internal-redirect saul replay passed\n");
}
