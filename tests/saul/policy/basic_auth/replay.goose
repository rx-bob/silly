import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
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
        print("basic_auth replay mismatch: ", name, " ", reply, "\n");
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

fn replay_htpasswd_verify(bundle: i64) {
    var s = basic_auth_subject::HtpasswdVerifyState {
    };
    let replay = start_machine(bundle, "HtpasswdVerify", basic_auth_subject::htpasswd_verify_snapshot(s));
    for id in 9 {
        let input = str("{\"name\":\"verify_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(basic_auth_subject::run_htpasswd_verify_case(s, id));
        finish_snap(replay, "verify_case", basic_auth_subject::htpasswd_verify_snapshot(s));
    }
    saul::replay_free(replay);
}

fn replay_ht_path_guard(bundle: i64) {
    var s = basic_auth_subject::HtPathGuardState {
    };
    let replay = start_machine(bundle, "HtPathGuard", basic_auth_subject::ht_path_guard_snapshot(s));
    for id in 9 {
        let input = str("{\"name\":\"guard_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(basic_auth_subject::run_ht_path_guard_case(s, id));
        finish_snap(replay, "guard_case", basic_auth_subject::ht_path_guard_snapshot(s));
    }
    saul::replay_free(replay);
}

fn replay_basic_auth_policy(bundle: i64) {
    var s = basic_auth_subject::BasicAuthPolicyState {
    };
    let replay = start_machine(bundle, "BasicAuthPolicy", basic_auth_subject::basic_auth_policy_snapshot(s));
    for id in 9 {
        let input = str("{\"name\":\"policy_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(basic_auth_subject::run_basic_auth_policy_case(s, id));
        finish_snap(replay, "policy_case", basic_auth_subject::basic_auth_policy_snapshot(s));
    }
    saul::replay_free(replay);
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/policy/basic_auth/BasicAuth.laws.saul", laws));
    assert(read_file("proofs/policy/basic_auth/BasicAuth.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "HtpasswdVerify",
        laws_name: "policy/basic_auth/BasicAuth.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "policy/basic_auth/BasicAuth.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_htpasswd_verify(bundle);
    replay_ht_path_guard(bundle);
    replay_basic_auth_policy(bundle);
}
