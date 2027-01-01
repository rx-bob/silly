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
        print("throttle_response replay mismatch: ", name, " ", reply, "\n");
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

fn parse_snap(s: throttle_response_subject::HeaderParseState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"accepted\":", bstr(s.accepted),
        ",\"stripped\":", bstr(s.stripped),
        ",\"rate_bps\":", s.rate_bps,
        ",\"header_count\":", s.header_count, "}}"
    );
}

fn bucket_snap(s: throttle_response_subject::TokenBucketState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"active\":", bstr(s.active),
        ",\"tokens\":", s.tokens,
        ",\"rem_milli\":", s.rem_milli,
        ",\"wait_ms\":", s.wait_ms, "}}"
    );
}

fn sched_snap(s: throttle_response_subject::SchedulingState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"enabled\":", bstr(s.enabled),
        ",\"disjoint\":", bstr(s.disjoint),
        ",\"isolated\":", bstr(s.isolated),
        ",\"slots_allocated\":", s.slots_allocated, "}}"
    );
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/policy/throttle_response/ThrottleResponse.laws.saul", laws));
    assert(read_file("proofs/policy/throttle_response/ThrottleResponse.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ThrottleHeaderParse",
        laws_name: "policy/throttle_response/ThrottleResponse.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "policy/throttle_response/ThrottleResponse.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);

    var s0 = throttle_response_subject::HeaderParseState {
    };
    let r_parse = start_machine(bundle, "ThrottleHeaderParse", parse_snap(s0));
    for i in 9 {
        begin(r_parse, str("{\"name\":\"parse_case\",\"args\":[", i, "]}"));
        var st = throttle_response_subject::eval_parse_case(i);
        finish_snap(r_parse, "ThrottleHeaderParse", parse_snap(st));
    }
    saul::replay_free(r_parse);

    var b0 = throttle_response_subject::TokenBucketState {
    };
    let r_bucket = start_machine(bundle, "ThrottleTokenBucket", bucket_snap(b0));
    for i in 9 {
        begin(r_bucket, str("{\"name\":\"bucket_case\",\"args\":[", i, "]}"));
        var st = throttle_response_subject::eval_bucket_case(i);
        finish_snap(r_bucket, "ThrottleTokenBucket", bucket_snap(st));
    }
    saul::replay_free(r_bucket);

    var sc0 = throttle_response_subject::SchedulingState {
    };
    let r_sched = start_machine(bundle, "ThrottleScheduling", sched_snap(sc0));
    for i in 8 {
        begin(r_sched, str("{\"name\":\"sched_case\",\"args\":[", i, "]}"));
        var st = throttle_response_subject::eval_sched_case(i);
        finish_snap(r_sched, "ThrottleScheduling", sched_snap(st));
    }
    saul::replay_free(r_sched);
    print("throttle_response saul replay passed\n");
}
