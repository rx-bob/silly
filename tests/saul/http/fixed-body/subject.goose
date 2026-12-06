import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import os;
import std;

fn check(bundle: i64, config: saul::Configuration&, length: i64, prefix: i64, cuts: i64) {
    let wire = "a\x00\xffNEXT";
    var reader = silly::new_body_reader(silly::BodyFraming.Fixed, length, silly::BodyLimits {
        });
    var reply: u8[>..] = [];
    let replay = saul::replay_start(bundle, config.machine);
    assert(replay != 0);
    defer saul::replay_free(replay);
    assert(saul::replay_begin_init(replay, str("[", length, "]"), reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, snapshot(reader, reader.status, 0, length, true), reply));
    assert(saul::reply_status(reply, true) == 0);

    var cursor: i64 = 0;
    for end in 0..(prefix + 1) {
        if end == 0 || end == prefix || (cuts & (1 << (end - 1))) != 0 {
            cursor += read_step(replay, reader, wire[cursor..end], length);
        }
    }
    reply.clear();
    assert(saul::replay_begin_action(replay, "{\"name\":\"eof\",\"args\":[]}", reply));
    assert(saul::reply_status(reply, false) == 0);
    let status = silly::finish_body(reader);
    reply.clear();
    assert(saul::replay_finish_action(replay, snapshot(reader, status, 0, length, false), reply));
    assert(saul::reply_status(reply, true) == 0);
    read_step(replay, reader, wire[cursor..], length);
}

fn snapshot(
    reader: silly::BodyReader&,
    status: silly::BodyStatus,
    consumed: i64,
    declared: i64,
    fresh: bool) -> u8[>..] {
    assert(status == silly::BodyStatus.NeedInput || status == silly::BodyStatus.Complete ||
        status == silly::BodyStatus.Truncated);
    return str("{\"status\":\"accepted\",\"state\":{\"remaining\":", reader.remaining,
        ",\"declared\":", declared, ",\"fresh\":", fresh,
        ",\"consumed\":", consumed,
        ",\"complete\":", status == silly::BodyStatus.Complete,
        ",\"truncated\":", status == silly::BodyStatus.Truncated,
        "}}");
}

fn read_step(replay: i64, reader: silly::BodyReader&, input: const u8[:], declared: i64) -> i64 {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, str("{\"name\":\"read\",\"args\":[", input.len, "]}"), reply));
    assert(saul::reply_status(reply, false) == 0);
    var output: u8[8] = [42; 8];
    let result = silly::read_body(reader, input, output, output.len);
    assert(result.produced == result.consumed);
    assert(output[..result.produced] == input[..result.consumed]);
    reply.clear();
    let state = snapshot(reader, result.status, result.consumed, declared, false);
    assert(saul::replay_finish_action(replay, state, reply));
    if saul::reply_status(reply, true) != 0 {
        print(reply);
        assert(false);
    }
    return result.consumed;
}

fn main() {
    var laws: u8[>..] = [];
    assert(read_file("laws/http/fixed-body/FixedBody.laws.saul", laws));
    var proof: u8[>..] = [];
    assert(read_file("proofs/http/fixed-body/FixedBody.proof.saul", proof));
    var config = saul::Configuration {
        machine: "FixedBody",
        laws_name: "http/fixed-body/FixedBody.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "http/fixed-body/FixedBody.proof.saul",
        proof: proof
    };
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print(reply);
        assert(false);
    }
    defer saul::bundle_free(bundle);
    var traces = 0;
    for length in 0..8 {
        for prefix in 0..8 {
            for cuts in 0..(1 << max(prefix - 1, 0)) {
                check(bundle, config, length, prefix, cuts);
                traces += 1;
            }
        }
    }
    print("FixedBody matched ", traces, " partition and EOF traces");
}
