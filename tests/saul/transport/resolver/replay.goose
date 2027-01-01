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
        print("resolver replay mismatch: ", name, " ", reply, "\n");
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

fn host_snap(s: resolver_subject::HostValidationState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"ok\":", bstr(s.ok),
        ",\"is_numeric\":", bstr(s.is_numeric),
        ",\"family\":", s.family,
        ",\"endpoint_count\":", s.endpoint_count, "}}"
    );
}

fn slot_snap(s: resolver_subject::SlotLifecycleState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"workers_spawned\":", s.workers_spawned,
        ",\"active_slots\":", s.active_slots,
        ",\"stale_dropped\":", bstr(s.stale_dropped),
        ",\"safe\":", bstr(s.safe), "}}"
    );
}

fn policy_snap(s: resolver_subject::PolicyState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"accepted\":", bstr(s.accepted),
        ",\"threads\":", s.threads,
        ",\"bounded\":", bstr(s.bounded), "}}"
    );
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/transport/resolver/ResolverConcurrency.laws.saul", laws));
    assert(read_file("proofs/transport/resolver/ResolverConcurrency.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ResolverHostValidation",
        laws_name: "transport/resolver/ResolverConcurrency.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "transport/resolver/ResolverConcurrency.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);

    let r_host = start_machine(bundle, "ResolverHostValidation",
        "{\"status\":\"accepted\",\"state\":{\"ok\":false,\"is_numeric\":false,\"family\":0,\"endpoint_count\":0}}");
    for cid in 10 {
        let req = str("{\"name\":\"host_case\",\"args\":[", cid, "]}");
        begin(r_host, req);
        var st = resolver_subject::run_host_case(cid);
        let snap = host_snap(st);
        finish_snap(r_host, str("host_case_", cid), snap);
    }
    saul::replay_free(r_host);

    let slot_init = str("{\"status\":\"accepted\",\"state\":{\"workers_spawned\":0,",
        "\"active_slots\":0,\"stale_dropped\":false,\"safe\":true}}");
    let r_slot = start_machine(bundle, "ResolverSlotLifecycle", slot_init);
    for cid in 9 {
        let req = str("{\"name\":\"slot_case\",\"args\":[", cid, "]}");
        begin(r_slot, req);
        var st = resolver_subject::run_slot_case(cid);
        let snap = slot_snap(st);
        finish_snap(r_slot, str("slot_case_", cid), snap);
    }
    saul::replay_free(r_slot);

    let r_pol = start_machine(bundle, "ResolverConcurrencyPolicy",
        "{\"status\":\"accepted\",\"state\":{\"accepted\":false,\"threads\":0,\"bounded\":true}}");
    for cid in 6 {
        let req = str("{\"name\":\"policy_case\",\"args\":[", cid, "]}");
        begin(r_pol, req);
        var st = resolver_subject::run_policy_case(cid);
        let snap = policy_snap(st);
        finish_snap(r_pol, str("policy_case_", cid), snap);
    }
    saul::replay_free(r_pol);
}
