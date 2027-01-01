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
        print("dos_detector replay mismatch: ", name, " ", reply, "\n");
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
    if v {
        return "true";
    }
    return "false";
}

fn window_ban_snapshot(s: dos_detector_subject::DosWindowBanState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"allowed\":",
        bstr(s.allowed),
        ",\"banned\":",
        bstr(s.banned),
        ",\"count\":",
        s.count,
        ",\"retry_after_ms\":",
        s.retry_after_ms,
        "}}"
    );
}

fn cache_eviction_snapshot(s: dos_detector_subject::DosCacheEvictionState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"active_ban_preserved\":",
        bstr(s.active_ban_preserved),
        ",\"key_unified\":",
        bstr(s.key_unified),
        ",\"isolated\":",
        bstr(s.isolated),
        ",\"occupied_slots\":",
        s.occupied_slots,
        "}}"
    );
}

fn policy_dispatch_snapshot(s: dos_detector_subject::DosPolicyDispatchState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"status\":",
        s.status,
        ",\"retry_after_sent\":",
        bstr(s.retry_after_sent),
        ",\"downstream_ran\":",
        bstr(s.downstream_ran),
        ",\"counted\":",
        bstr(s.counted),
        "}}"
    );
}

fn replay_window_ban(bundle: i64) {
    var s = dos_detector_subject::DosWindowBanState {
    };
    let replay = start_machine(bundle, "DosWindowBan", window_ban_snapshot(s));
    for id in 9 {
        let input = str("{\"name\":\"window_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(dos_detector_subject::run_window_ban_case(s, id));
        finish_snap(replay, "window_case", window_ban_snapshot(s));
    }
    saul::replay_free(replay);
}

fn replay_cache_eviction(bundle: i64) {
    var s = dos_detector_subject::DosCacheEvictionState {
    };
    let replay = start_machine(bundle, "DosCacheEviction", cache_eviction_snapshot(s));
    for id in 8 {
        let input = str("{\"name\":\"cache_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(dos_detector_subject::run_cache_eviction_case(s, id));
        finish_snap(replay, "cache_case", cache_eviction_snapshot(s));
    }
    saul::replay_free(replay);
}

fn replay_policy_dispatch(bundle: i64) {
    var s = dos_detector_subject::DosPolicyDispatchState {
    };
    let replay = start_machine(bundle, "DosPolicyDispatch", policy_dispatch_snapshot(s));
    for id in 9 {
        let input = str("{\"name\":\"policy_case\",\"args\":[", id, "]}");
        begin(replay, input);
        assert(dos_detector_subject::run_policy_dispatch_case(s, id));
        finish_snap(replay, "policy_case", policy_dispatch_snapshot(s));
    }
    saul::replay_free(replay);
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/policy/dos_detector/DosDetector.laws.saul", laws));
    assert(read_file("proofs/policy/dos_detector/DosDetector.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "DosWindowBan",
        laws_name: "policy/dos_detector/DosDetector.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "policy/dos_detector/DosDetector.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    replay_window_ban(bundle);
    replay_cache_eviction(bundle);
    replay_policy_dispatch(bundle);
    print("dos_detector saul replay passed\n");
}
