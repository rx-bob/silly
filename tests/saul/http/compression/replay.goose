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

fn finish(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = compress_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("compression replay mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_trace(bundle: i64, s: compress_subject::CompressSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "ResponseCompression");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let init_snap = compress_subject::snapshot(s, true);
    assert(saul::replay_finish_init(replay, init_snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply, " snap=", init_snap, "\n");
        assert(false);
    }
    return replay;
}

fn bstr(v: bool) -> u8[:] {
    return if v { "true" } else { "false" };
}

fn step_global(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, br: bool, zstd: bool, gzip: bool, min_size: i64) {
    let input = str("{\"name\":\"set_global_policy\",\"args\":[", bstr(br), ",", bstr(zstd), ",", bstr(gzip), ",", min_size, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_global_policy(s, br, zstd, gzip, min_size));
}

fn step_child_policy(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, br: bool, zstd: bool, gzip: bool, min_size: i64) {
    let input = str("{\"name\":\"set_child_policy\",\"args\":[", bstr(br), ",", bstr(zstd), ",", bstr(gzip), ",", min_size, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_child_policy(s, br, zstd, gzip, min_size));
}

fn step_ctx(
    replay: i64,
    name: u8[:],
    s: compress_subject::CompressSubject&,
    mime_comp: bool,
    has_ce: bool,
    no_tx: bool,
    is_range: bool,
    bodyless: bool,
    strong_etag: bool,
    exist_vary: bool,
    stream_unk: bool,
    below_min: bool,
) {
    let input = str(
        "{\"name\":\"set_response_context\",\"args\":[",
        bstr(mime_comp), ",", bstr(has_ce), ",", bstr(no_tx), ",",
        bstr(is_range), ",", bstr(bodyless), ",", bstr(strong_etag), ",",
        bstr(exist_vary), ",", bstr(stream_unk), ",", bstr(below_min),
        "]}"
    );
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_response_context(
        s, mime_comp, has_ce, no_tx, is_range, bodyless, strong_etag, exist_vary, stream_unk, below_min
    ));
}

fn step_eval(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, q_br: i64, q_zstd: i64, q_gzip: i64) {
    let input = str("{\"name\":\"evaluate_child\",\"args\":[", q_br, ",", q_zstd, ",", q_gzip, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::evaluate_child(s, q_br, q_zstd, q_gzip));
}

fn step_stream_start(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, q_br: i64, q_zstd: i64, q_gzip: i64) {
    let input = str("{\"name\":\"stream_start\",\"args\":[", q_br, ",", q_zstd, ",", q_gzip, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::stream_start(s, q_br, q_zstd, q_gzip));
}

fn step_stream_produce(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, bytes: i64) {
    let input = str("{\"name\":\"stream_produce\",\"args\":[", bytes, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::stream_produce(s, bytes));
}

fn step_stream_drain(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, bytes: i64) {
    let input = str("{\"name\":\"stream_drain\",\"args\":[", bytes, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::stream_drain(s, bytes));
}

fn step_stream_finish(replay: i64, name: u8[:], s: compress_subject::CompressSubject&) {
    begin(replay, "{\"name\":\"stream_finish\",\"args\":[]}");
    finish(replay, name, s, compress_subject::stream_finish(s));
}

fn step_stream_cancel(replay: i64, name: u8[:], s: compress_subject::CompressSubject&) {
    begin(replay, "{\"name\":\"stream_cancel\",\"args\":[]}");
    finish(replay, name, s, compress_subject::stream_cancel(s));
}

fn trace_all(replay: i64, s: compress_subject::CompressSubject&) {
    // 1. Tie-break: br > zstd > gzip when all q=1000
    step_eval(replay, "br wins tie", s, 1000, 1000, 1000);
    // 2. Quality ordering: gzip q=900 > br q=500
    step_eval(replay, "gzip higher q", s, 500, 0, 900);
    // 3. Strong ETag + streaming unknown len -> weakened + Content-Length cleared
    step_ctx(replay, "strong etag + stream unk", s, true, false, false, false, false, true, false, true, false);
    step_eval(replay, "eval strong etag", s, 1000, 1000, 1000);
    // 4. Below min size -> skip
    step_ctx(replay, "below min size", s, true, false, false, false, false, false, false, false, true);
    step_eval(replay, "eval below min size", s, 1000, 1000, 1000);
    // 5. Already encoded -> skip
    step_ctx(replay, "already encoded", s, true, true, false, false, false, false, false, false, false);
    step_eval(replay, "eval already encoded", s, 1000, 1000, 1000);
    // 6. Cache-Control: no-transform -> skip
    step_ctx(replay, "no transform", s, true, false, true, false, false, false, false, false, false);
    step_eval(replay, "eval no transform", s, 1000, 1000, 1000);
    // 7. Non-compressible MIME -> skip
    step_ctx(replay, "non compressible mime", s, false, false, false, false, false, false, false, false, false);
    step_eval(replay, "eval non compressible", s, 1000, 1000, 1000);
    // 8. Range / 206 -> skip
    step_ctx(replay, "range 206", s, true, false, false, true, false, false, false, false, false);
    step_eval(replay, "eval range 206", s, 1000, 1000, 1000);
    // 9. Bodyless / HEAD -> skip
    step_ctx(replay, "bodyless", s, true, false, false, false, true, false, false, false, false);
    step_eval(replay, "eval bodyless", s, 1000, 1000, 1000);
    // 10. Child override does not leak to sibling
    step_global(replay, "global all", s, true, true, true, 256);
    step_child_policy(replay, "child gzip only", s, false, false, true, 512);
    step_ctx(replay, "normal ctx", s, true, false, false, false, false, false, false, false, false);
    step_eval(replay, "eval child gzip only", s, 1000, 1000, 1000);
    // 11. Slow-reader stream backpressure & finish
    step_stream_start(replay, "stream start", s, 1000, 1000, 1000);
    step_stream_produce(replay, "produce 1024", s, 1024);
    step_stream_drain(replay, "drain 1024", s, 1024);
    step_stream_finish(replay, "stream finish", s);
    // 12. Stream cancel zero slot leak
    step_stream_start(replay, "stream start 2", s, 1000, 1000, 1000);
    step_stream_produce(replay, "produce 1024 (cancel)", s, 1024);
    step_stream_cancel(replay, "stream cancel", s);
}

fn::main() {
    let fault = compress_subject::ACTIVE_FAULT;
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/http/compression/ResponseCompression.laws.saul", laws));
    assert(read_file("proofs/http/compression/ResponseCompression.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "ResponseCompression",
        laws_name: "http/compression/ResponseCompression.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "http/compression/ResponseCompression.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);

    var s = compress_subject::CompressSubject {};
    compress_subject::init_subject(s, fault);
    defer compress_subject::cleanup_subject(s);
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    trace_all(replay, s);

    print("compression saul replay passed (fault=", fault, ")\n");
}
