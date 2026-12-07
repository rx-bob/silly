namespace observations;

import saul from "../../../../saul.goose";

import os;
import std;

struct Observation {
    label: const u8[:],
    action: const u8[:],
    state: const u8[:],
}

struct ReplaySpec {
    machine: const u8[:],
    contract: const u8[:],
    control_label: const u8[:],
    control_field: const u8[:],
    control_expected: const u8[:],
    control_replacement: const u8[:],
    control_name: const u8[:],
}

fn observation(row: u8[:]) -> Observation {
    let first = find(row, "\t");
    assert(first > 0);
    let after = row[first + 1..];
    let second = find(after, "\t");
    assert(second > 0);
    return Observation {
        label: row[..first],
        action: after[..second],
        state: after[second + 1..],
    };
}

fn open_bundle(spec: ReplaySpec) -> i64 {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    var reply: u8[>..] = [];
    let laws_name = str(spec.contract, ".laws.saul");
    let proof_name = str(spec.contract, ".proof.saul");
    assert(read_file(str("laws/", laws_name), laws));
    assert(read_file(str("proofs/", proof_name), proof));
    let config = saul::Configuration {
        machine: spec.machine,
        laws_name: laws_name,
        laws: laws,
        has_proof: true,
        proof_name: proof_name,
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print("failed to open ", spec.machine, " bundle: ", reply);
        assert(false);
    }
    return bundle;
}

fn check_reply(reply: u8[:], label: u8[:], finish: bool) {
    if saul::reply_status(reply, finish) != 0 {
        print(label, " production mismatch ", reply);
        assert(false);
    }
}

fn corrupt_state(state: u8[:], spec: ReplaySpec) -> u8[>..] {
    let field = str("\"", spec.control_field, "\":", spec.control_expected);
    let start = find(state, field);
    assert(start >= 0);
    return str(state[..start], "\"", spec.control_field, "\":", spec.control_replacement,
        state[start + field.len..]);
}

fn check_control(replay: i64, observed: Observation, spec: ReplaySpec, reply: u8[>..]&) {
    assert(saul::replay_finish_action(replay, corrupt_state(observed.state, spec), reply));
    assert(saul::reply_status(reply, true) == 3);
    assert(find(reply, str("\"field_path\":[\"", spec.control_field, "\"]")) >= 0);
    print(spec.control_name, ": expected ", spec.control_field, " mismatch: ", reply);
}

fn replay_observations(bundle: i64, spec: ReplaySpec, data: u8[:], negative: bool) -> i64 {
    var replay: i64 = 0;
    var rows: i64 = 0;
    var start: i64 = 0;
    for end in data.len {
        if data[end] != '\n' {
            continue;
        }
        let observed = observation(data[start..end]);
        start = end + 1;
        var reply: u8[>..] = [];
        if observed.label == "init" {
            if replay != 0 {
                saul::replay_free(replay);
            }
            replay = saul::replay_start(bundle, spec.machine);
            assert(replay != 0);
            assert(saul::replay_begin_init(replay, observed.action, reply));
            check_reply(reply, observed.label, false);
            reply.clear();
            assert(saul::replay_finish_init(replay, observed.state, reply));
        } else {
            assert(replay != 0);
            assert(saul::replay_begin_action(replay, observed.action, reply));
            check_reply(reply, observed.label, false);
            reply.clear();
            if negative && observed.label == spec.control_label {
                check_control(replay, observed, spec, reply);
                saul::replay_free(replay);
                return rows;
            }
            assert(saul::replay_finish_action(replay, observed.state, reply));
        }
        check_reply(reply, observed.label, true);
        rows += 1;
    }
    assert(start == data.len);
    assert(replay != 0);
    saul::replay_free(replay);
    assert(!negative);
    return rows;
}
