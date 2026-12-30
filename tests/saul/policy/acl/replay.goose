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
        print("acl replay mismatch: ", name, " ", reply, "\n");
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

fn replay_trie(bundle: i64) {
    var s = acl_subject::TrieState {
    };
    let replay = start_machine(bundle, "TrieAddrMatch", acl_subject::trie_snapshot(s));
    for id in 8 {
        let input = str("{\"name\":\"check_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(acl_subject::run_trie_case(s, id));
        finish_snap(replay, "check_case", acl_subject::trie_snapshot(s));
    }
    saul::replay_free(replay);
}

fn replay_client_ip(bundle: i64) {
    var s = acl_subject::ClientIpState {
    };
    let replay = start_machine(bundle, "ClientIpTrust", acl_subject::client_ip_snapshot(s));
    for id in 7 {
        let input = str("{\"name\":\"resolve_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(acl_subject::run_client_ip_case(s, id));
        finish_snap(replay, "resolve_case", acl_subject::client_ip_snapshot(s));
    }
    saul::replay_free(replay);
}

fn replay_acl_eval(bundle: i64) {
    var s = acl_subject::AclEvalState {
    };
    let replay = start_machine(bundle, "AclEvaluate", acl_subject::acl_eval_snapshot(s));
    for id in 9 {
        let input = str("{\"name\":\"eval_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(acl_subject::run_acl_case(s, id));
        finish_snap(replay, "eval_case", acl_subject::acl_eval_snapshot(s));
    }
    saul::replay_free(replay);
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/policy/acl/AccessControl.laws.saul", laws));
    assert(read_file("proofs/policy/acl/AccessControl.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "TrieAddrMatch",
        laws_name: "policy/acl/AccessControl.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "policy/acl/AccessControl.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_trie(bundle);
    replay_client_ip(bundle);
    replay_acl_eval(bundle);
    print("acl saul replay passed\n");
}
