import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.subject;

let EXPECTED_OBSERVATIONS = 14;

struct Observation {
    label: const u8[:],
    action: const u8[:],
    state: const u8[:],
}

fn observation(row: const u8[:]) -> Observation {
    var first_tab: i64 = -1;
    var second_tab: i64 = -1;
    for index in row.len {
        if row[index] == '\t' {
            if first_tab < 0 {
                first_tab = index;
            } else {
                second_tab = index;
                break;
            }
        }
    }
    assert(first_tab > 0);
    assert(second_tab > first_tab);
    return Observation {
        label: row[..first_tab],
        action: row[first_tab + 1..second_tab],
        state: row[second_tab + 1..],
    };
}

fn open_bundle() -> i64 {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    var reply: u8[>..] = [];
    assert(read_file("laws/http2/streams/Http2Streams.laws.saul", laws));
    assert(read_file("proofs/http2/streams/Http2Streams.proof.saul", proof));
    let config = saul::Configuration {
        machine: "Http2Streams",
        laws_name: "Http2Streams.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "Http2Streams.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print(reply);
        assert(false);
    }
    return bundle;
}

fn corrupt_active(state: const u8[:]) -> u8[>..] {
    let field = "\"owner_active\":1";
    let start = find(state, field);
    assert(start >= 0);
    return str(state[..start], "\"owner_active\":2", state[start + field.len..]);
}

fn replay_observations(bundle: i64, data: const u8[:], negative: bool) -> i64 {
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
            replay = saul::replay_start(bundle, "Http2Streams");
            assert(replay != 0);
            assert(saul::replay_begin_init(replay, observed.action, reply));
            if saul::reply_status(reply, false) != 0 {
                print("http2 streams init begin ", reply);
                assert(false);
            }
            reply.clear();
            assert(saul::replay_finish_init(replay, observed.state, reply));
        } else {
            assert(replay != 0);
            assert(saul::replay_begin_action(replay, observed.action, reply));
            assert(saul::reply_status(reply, false) == 0);
            reply.clear();
            if negative && observed.label == "first-open" {
                assert(saul::replay_finish_action(replay, corrupt_active(observed.state), reply));
                assert(saul::reply_status(reply, true) == 3);
                assert(find(reply, "\"field_path\":[\"owner_active\"]") >= 0);
                print("http2_streams_wrong_active: expected owner_active mismatch");
                saul::replay_free(replay);
                return rows;
            }
            assert(saul::replay_finish_action(replay, observed.state, reply));
        }
        if saul::reply_status(reply, true) != 0 {
            print(observed.label, " production mismatch ", reply);
            assert(false);
        }
        rows += 1;
    }
    assert(start == data.len);
    assert(replay != 0);
    saul::replay_free(replay);
    assert(!negative);
    return rows;
}

fn::main() {
    let bundle = open_bundle();
    defer saul::bundle_free(bundle);
    let data = http2_streams_subject::trace();
    let count = replay_observations(bundle, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = replay_observations(bundle, data, true);
    assert(count > control_rows);
    print("http2 streams production replay observations=", count, " negative controls=1");
}
