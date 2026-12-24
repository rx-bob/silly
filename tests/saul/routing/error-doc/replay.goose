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
        print("error-doc replay mismatch: ", name, " ", reply, "\n");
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

fn replay_lookup(bundle: i64) {
    var s = error_doc_subject::LookupState {
    };
    let replay = start_machine(bundle, "ErrorDocLookup",
        error_doc_subject::lookup_snapshot(s, true));
    for id in 7 {
        let input = str("{\"name\":\"check_lookup\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = error_doc_subject::run_lookup(s, id);
        finish_snap(replay, "check_lookup", error_doc_subject::lookup_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_metadata(bundle: i64) {
    var s = error_doc_subject::MetadataState {
    };
    let replay = start_machine(bundle, "ErrorDocMetadata",
        error_doc_subject::metadata_snapshot(s, true));
    for id in 4 {
        let input = str("{\"name\":\"check_merge\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = error_doc_subject::run_merge(s, id);
        finish_snap(replay, "check_merge", error_doc_subject::metadata_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn replay_recursion(bundle: i64) {
    var s = error_doc_subject::RecursionState {
    };
    let replay = start_machine(bundle, "ErrorDocRecursion",
        error_doc_subject::recursion_snapshot(s, true));
    for id in 6 {
        let input = str("{\"name\":\"check_recursion\",\"args\":[", id, "]}");
        begin(replay, input);
        let ok = error_doc_subject::run_recursion(s, id);
        finish_snap(replay, "check_recursion", error_doc_subject::recursion_snapshot(s, ok));
    }
    saul::replay_free(replay);
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/routing/error-doc/ErrorDoc.laws.saul", laws));
    assert(read_file("proofs/routing/error-doc/ErrorDoc.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ErrorDocLookup",
        laws_name: "routing/error-doc/ErrorDoc.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "routing/error-doc/ErrorDoc.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_lookup(bundle);
    replay_metadata(bundle);
    replay_recursion(bundle);
    print("error-doc saul replay passed\n");
}
