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
    if saul::reply_status(reply, false) != 0 {
        print("begin mismatch: ", input, " -> ", reply, "\n");
        assert(false);
    }
}

fn finish_snap(replay: i64, name: u8[:], snap: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("forward-connect replay mismatch: ", name, " ", reply, "\n");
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

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn acl_snap(s: forward_connect_subject::AclState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"compiled_ok\":", bstr(s.compiled_ok),
        ",\"allowed\":", bstr(s.allowed),
        ",\"is_unspecified\":", bstr(s.is_unspecified),
        ",\"canonical_family\":", s.canonical_family,
        ",\"status_code\":", s.status_code,
        ",\"approved_count\":", s.approved_count,
        ",\"sockets_opened\":", s.sockets_opened, "}}"
    );
}

fn race_snap(s: forward_connect_subject::RaceState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"in_flight\":", s.in_flight,
        ",\"terminal\":", bstr(s.terminal),
        ",\"winner_slot\":", s.winner_slot,
        ",\"winner_valid_endpoint\":", bstr(s.winner_valid_endpoint),
        ",\"interleaved_v6_first\":", bstr(s.interleaved_v6_first),
        ",\"delay_held\":", bstr(s.delay_held),
        ",\"status_code\":", s.status_code, "}}"
    );
}

fn lifecycle_snap(s: forward_connect_subject::LifecycleState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"connected\":", bstr(s.connected),
        ",\"sent_200\":", bstr(s.sent_200),
        ",\"status_code\":", s.status_code,
        ",\"force_close\":", bstr(s.force_close),
        ",\"active_slots\":", s.active_slots,
        ",\"resolver_threads\":", s.resolver_threads,
        ",\"stale_dropped\":", bstr(s.stale_dropped),
        ",\"declined\":", bstr(s.declined),
        ",\"config_ok\":", bstr(s.config_ok), "}}"
    );
}

fn replay_acl(bundle: i64) {
    let init_s = forward_connect_subject::AclState {
        compiled_ok: true,
        allowed: false,
        is_unspecified: false,
        canonical_family: 0,
        status_code: 0,
        approved_count: 0,
        sockets_opened: 0,
    };
    let r = start_machine(bundle, "ConnectDestinationAcl", acl_snap(init_s));
    defer saul::replay_free(r);
    for i in 0..10 {
        let arg = str("{\"name\":\"acl_case\",\"args\":[", i, "]}");
        begin(r, arg);
        let st = forward_connect_subject::run_acl_case(i);
        finish_snap(r, str("acl_case_", i), acl_snap(st));
    }
}

fn replay_race(bundle: i64) {
    let init_s = forward_connect_subject::RaceState {
    };
    let r = start_machine(bundle, "HappyEyeballsRace", race_snap(init_s));
    defer saul::replay_free(r);
    for i in 0..10 {
        let arg = str("{\"name\":\"race_case\",\"args\":[", i, "]}");
        begin(r, arg);
        let st = forward_connect_subject::run_race_case(i);
        finish_snap(r, str("race_case_", i), race_snap(st));
    }
}

fn replay_lifecycle(bundle: i64) {
    let init_s = forward_connect_subject::LifecycleState {
    };
    let r = start_machine(bundle, "ForwardConnectLifecycle", lifecycle_snap(init_s));
    defer saul::replay_free(r);
    for i in 0..10 {
        let arg = str("{\"name\":\"lifecycle_case\",\"args\":[", i, "]}");
        begin(r, arg);
        let st = forward_connect_subject::run_lifecycle_case(i);
        finish_snap(r, str("lifecycle_case_", i), lifecycle_snap(st));
    }
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/proxy/forward-connect/ForwardConnect.laws.saul", laws));
    assert(read_file("proofs/proxy/forward-connect/ForwardConnect.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ConnectDestinationAcl",
        laws_name: "proxy/forward-connect/ForwardConnect.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "proxy/forward-connect/ForwardConnect.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_acl(bundle);
    replay_race(bundle);
    replay_lifecycle(bundle);
    print("forward-connect saul replay passed\n");
}
