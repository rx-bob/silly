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
        print("request-env replay mismatch: ", name, " ", reply, "\n");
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

fn replay_validate(bundle: i64) {
    var s = request_env_subject::ValidateState {
    };
    let replay = start_machine(bundle, "RequestEnvValidate", request_env_subject::validate_snapshot(s, true));
    for id in 8 {
        let input = str("{\"name\":\"check_case\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = request_env_subject::run_validate(s, id);
        finish_snap(replay, "check_case", request_env_subject::validate_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_scopes(bundle: i64) {
    var s = request_env_subject::ScopeState {
    };
    let replay = start_machine(bundle, "RequestEnvScopes", request_env_subject::scope_snapshot(s, true));
    for id in 9 {
        let input = str("{\"name\":\"resolve_case\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = request_env_subject::run_scope(s, id);
        finish_snap(replay, "resolve_case", request_env_subject::scope_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_access_log(bundle: i64) {
    var s = request_env_subject::AccessLogState {
    };
    let replay = start_machine(bundle, "RequestEnvAccessLog", request_env_subject::access_log_snapshot(s, true));
    for id in 6 {
        let input = str("{\"name\":\"log_case\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = request_env_subject::run_access_log(s, id);
        finish_snap(replay, "log_case", request_env_subject::access_log_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/policy/request-env/RequestEnv.laws.saul", laws));
    assert(read_file("proofs/policy/request-env/RequestEnv.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "RequestEnvValidate",
        laws_name: "policy/request-env/RequestEnv.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "policy/request-env/RequestEnv.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_validate(bundle);
    replay_scopes(bundle);
    replay_access_log(bundle);
    print("request-env saul replay passed\n");
}
