import saul from "../../../../../saul.goose";

import os;
import std;

import.subject;

let EXPECTED_OBSERVATIONS = 38;

fn open_bundle() -> i64 {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    var reply: u8[>..] = [];
    assert(read_file("laws/tls/client-auth/ClientAuth.laws.saul", laws));
    assert(read_file("proofs/tls/client-auth/ClientAuth.proof.saul", proof));
    var config = saul::Configuration {
        machine: "ClientAuth",
        laws_name: "ClientAuth.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "ClientAuth.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print(reply);
        assert(false);
    }
    return bundle;
}

fn replay_observations(bundle: i64, data: const u8[:], negative: bool) -> i64 {
    var replay: i64 = 0;
    var rows: i64 = 0;
    var start: i64 = 0;
    for end in data.len {
        if data[end] != '\n' {
            continue;
        }
        let observed = client_auth_subject::observation(data[start..end]);
        start = end + 1;
        var reply: u8[>..] = [];
        if observed.label == "init" {
            if replay != 0 {
                saul::replay_free(replay);
            }
            replay = saul::replay_start(bundle, "ClientAuth");
            assert(replay != 0);
            assert(saul::replay_begin_init(replay, observed.action, reply));
            assert(saul::reply_status(reply, false) == 0);
            reply.clear();
            assert(saul::replay_finish_init(replay, observed.state, reply));
        } else {
            assert(replay != 0);
            assert(saul::replay_begin_action(replay, observed.action, reply));
            if saul::reply_status(reply, false) != 0 {
                print(observed.label, " begin mismatch ", reply);
                assert(false);
            }
            reply.clear();
            if negative && observed.label == "trusted-a" {
                assert(saul::replay_finish_action(replay, client_auth_subject::corrupt_token(observed.state), reply));
                assert(saul::reply_status(reply, true) == 3);
                assert(find(reply, "\"field_path\":[\"verified\"]") >= 0);
                print("client_auth_token_mismatch: expected verified field mismatch: ", reply);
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
    let argv = args();
    assert(argv.len == 2);
    var data: u8[>..] = [];
    assert(read_file(argv[1], data));
    let bundle = open_bundle();
    defer saul::bundle_free(bundle);
    let count = replay_observations(bundle, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = replay_observations(bundle, data, true);
    assert(count > control_rows);
    print("client-auth production replay observations=", count, " negative controls=1");
}
