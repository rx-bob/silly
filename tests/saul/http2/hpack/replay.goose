namespace hpack_replay;

import hpack from "../../../../src/http2/hpack";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";

import std;

import.subject;

fn start_action(replay: i64, action: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, action, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish(replay: i64, action: u8[:], decoder: hpack::HpackDecoder&,
    lookup: hpack_subject::LookupObservation&, observations: i64&) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, hpack_subject::snapshot(decoder, lookup), reply));
    if saul::reply_status(reply, true) != 0 {
        print("hpack-table mismatch: ", action, " ", reply);
        assert(false);
    }
    observations += 1;
}

fn trace(replay: i64, decoder: hpack::HpackDecoder&,
    lookup: hpack_subject::LookupObservation&, observations: i64&) {
    let initial_limit = "{\"name\":\"resize\",\"args\":[110]}";
    hpack_replay::start_action(replay, initial_limit);
    assert(hpack_subject::resize(decoder, 110));
    hpack_replay::finish(replay, initial_limit, decoder, lookup, observations);

    let first = "{\"name\":\"insert\",\"args\":[1,57,25]}";
    hpack_replay::start_action(replay, first);
    assert(hpack_subject::decode_first(decoder));
    hpack_replay::finish(replay, first, decoder, lookup, observations);

    let second = "{\"name\":\"insert\",\"args\":[2,53,21]}";
    hpack_replay::start_action(replay, second);
    assert(hpack_subject::decode_second(decoder));
    hpack_replay::finish(replay, second, decoder, lookup, observations);

    let third = "{\"name\":\"insert\",\"args\":[3,50,18]}";
    hpack_replay::start_action(replay, third);
    assert(hpack_subject::decode_third(decoder));
    hpack_replay::finish(replay, third, decoder, lookup, observations);

    let shrink = "{\"name\":\"resize\",\"args\":[60]}";
    hpack_replay::start_action(replay, shrink);
    assert(hpack_subject::resize(decoder, 60));
    hpack_replay::finish(replay, shrink, decoder, lookup, observations);

    let newest = "{\"name\":\"lookup\",\"args\":[1]}";
    hpack_replay::start_action(replay, newest);
    hpack_subject::lookup(decoder, 1, lookup);
    hpack_replay::finish(replay, newest, decoder, lookup, observations);

    let missing = "{\"name\":\"lookup\",\"args\":[2]}";
    hpack_replay::start_action(replay, missing);
    hpack_subject::lookup(decoder, 2, lookup);
    hpack_replay::finish(replay, missing, decoder, lookup, observations);

    let oversize = "{\"name\":\"oversize\",\"args\":[3,62,30]}";
    hpack_replay::start_action(replay, oversize);
    assert(hpack_subject::insert_oversize(decoder));
    lookup = hpack_subject::LookupObservation {
    };
    hpack_replay::finish(replay, oversize, decoder, lookup, observations);
    assert(observations == 8);
    print("hpack table production replay passed (", observations, " observations)");
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/http2/hpack/HpackTable.laws.saul", laws));
    assert(read_file("proofs/http2/hpack/HpackTable.proof.saul", proof));
    let config = saul::Configuration {
        machine: "HpackTable",
        laws_name: "http2/hpack/HpackTable.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "http2/hpack/HpackTable.proof.saul",
        proof: proof,
    };
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    reply.clear();
    var decoder = hpack::HpackDecoder {
    };
    var lookup = hpack_subject::LookupObservation {
    };
    var observations: i64 = 0;
    let replay = saul::replay_start(bundle, "HpackTable");
    assert(replay != 0);
    defer saul::replay_free(replay);
    assert(saul::replay_begin_init(replay, "[4096]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, hpack_subject::snapshot(decoder, lookup), reply));
    assert(saul::reply_status(reply, true) == 0);

    hpack_replay::trace(replay, decoder, lookup, observations);
    assert(observations == 8);
    print("hpack table production replay passed (", observations, " observations)");
}
