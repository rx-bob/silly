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
        print("reproxy replay mismatch: ", name, " ", reply, "\n");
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

fn replay_config(bundle: i64) {
    var s = reproxy_subject::ConfigState {
    };
    let replay = start_machine(bundle, "ReproxyConfig",
        reproxy_subject::config_snapshot(s, true));
    for id in 8 {
        let input = str("{\"name\":\"check_config\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = reproxy_subject::run_config(s, id);
        finish_snap(replay, "check_config", reproxy_subject::config_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_headers(bundle: i64) {
    var s = reproxy_subject::HeaderState {
    };
    let replay = start_machine(bundle, "ReproxyMethodAndHeaders",
        reproxy_subject::header_snapshot(s, true));
    for id in 6 {
        let input = str("{\"name\":\"check_headers\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = reproxy_subject::run_headers(s, id);
        finish_snap(replay, "check_headers", reproxy_subject::header_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_delegation(bundle: i64) {
    var s = reproxy_subject::DelegationState {
    };
    let replay = start_machine(bundle, "ReproxyDelegation",
        reproxy_subject::delegation_snapshot(s, true));
    for id in 6 {
        let input = str("{\"name\":\"check_delegation\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = reproxy_subject::run_delegation(s, id);
        finish_snap(replay, "check_delegation", reproxy_subject::delegation_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/routing/reproxy/Reproxy.laws.saul", laws));
    assert(read_file("proofs/routing/reproxy/Reproxy.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ReproxyConfig",
        laws_name: "routing/reproxy/Reproxy.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "routing/reproxy/Reproxy.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_config(bundle);
    replay_headers(bundle);
    replay_delegation(bundle);
    print("reproxy saul replay passed\n");
}
