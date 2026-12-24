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
    return if v {
        "true"
    } else {
        "false"
    };
}

fn step_global(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, p: compress_subject::PolicyState) {
    let input = str(
        "{\"name\":\"set_global_policy\",\"args\":[",
        bstr(p.br), ",", bstr(p.zstd), ",", bstr(p.gzip), ",", p.min_size, "]}",
    );
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_global_policy(s, p.br, p.zstd, p.gzip, p.min_size));
}

fn step_child_policy(
    replay: i64,
    name: u8[:],
    s: compress_subject::CompressSubject&,
    p: compress_subject::PolicyState,
) {
    let input = str(
        "{\"name\":\"set_child_policy\",\"args\":[",
        bstr(p.br), ",", bstr(p.zstd), ",", bstr(p.gzip), ",", p.min_size, "]}",
    );
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_child_policy(s, p.br, p.zstd, p.gzip, p.min_size));
}

fn step_ctx(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, ctx: compress_subject::ResponseContext) {
    let input = str(
        "{\"name\":\"set_response_context\",\"args\":[",
        bstr(ctx.mime_compressible), ",", bstr(ctx.has_content_encoding), ",", bstr(ctx.no_transform), ",",
        bstr(ctx.is_range_or_206), ",", bstr(ctx.is_bodyless_status_or_head), ",", bstr(ctx.strong_etag), ",",
        bstr(ctx.existing_vary), ",", bstr(ctx.streaming_unknown_len), ",", bstr(ctx.below_min_size),
        "]}",
    );
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_response_context(s, ctx));
}

fn step_hint(
    replay: i64,
    name: u8[:],
    s: compress_subject::CompressSubject&,
    hint: i64,
    weak_etag: bool,
    vary_has_ae_or_star: bool,
) {
    let input = str(
        "{\"name\":\"set_hint_and_metadata\",\"args\":[",
        hint, ",", bstr(weak_etag), ",", bstr(vary_has_ae_or_star), "]}",
    );
    begin(replay, input);
    finish(replay, name, s, compress_subject::set_hint_and_metadata(s, hint, weak_etag, vary_has_ae_or_star));
}

fn step_eval(replay: i64, name: u8[:], s: compress_subject::CompressSubject&, q_br: i64, q_zstd: i64, q_gzip: i64) {
    let input = str("{\"name\":\"evaluate_child\",\"args\":[", q_br, ",", q_zstd, ",", q_gzip, "]}");
    begin(replay, input);
    finish(replay, name, s, compress_subject::evaluate_child(s, q_br, q_zstd, q_gzip));
}

fn step_stream_start(
    replay: i64,
    name: u8[:],
    s: compress_subject::CompressSubject&,
    q_br: i64,
    q_zstd: i64,
    q_gzip: i64,
) {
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

fn trace_eval_cases(replay: i64, s: compress_subject::CompressSubject&) {
    // 1. Tie-break: br > zstd > gzip when all q=1000
    step_eval(replay, "br wins tie", s, 1000, 1000, 1000);
    // 2. Quality ordering: gzip q=900 > br q=500
    step_eval(replay, "gzip higher q", s, 500, 0, 900);
    // 3. Strong ETag + streaming unknown len -> weakened + Content-Length cleared
    step_ctx(
        replay,
        "strong etag + stream unk",
        s,
        compress_subject::ResponseContext {
            strong_etag: true,
            streaming_unknown_len: true,
            ..
        },
    );
    step_eval(replay, "eval strong etag", s, 1000, 1000, 1000);
    // 4. Below min size -> skip
    step_ctx(replay, "below min size", s, compress_subject::ResponseContext {
        below_min_size: true,
        ..
    });
    step_eval(replay, "eval below min size", s, 1000, 1000, 1000);
    // 5. Already encoded -> skip
    step_ctx(replay, "already encoded", s, compress_subject::ResponseContext {
        has_content_encoding: true,
        ..
    });
    step_eval(replay, "eval already encoded", s, 1000, 1000, 1000);
    // 6. Cache-Control: no-transform -> skip
    step_ctx(replay, "no transform", s, compress_subject::ResponseContext {
        no_transform: true,
        ..
    });
    step_eval(replay, "eval no transform", s, 1000, 1000, 1000);
    // 7. Non-compressible MIME -> skip
    step_ctx(
        replay,
        "non compressible mime",
        s,
        compress_subject::ResponseContext {
            mime_compressible: false,
            ..
        },
    );
    step_eval(replay, "eval non compressible", s, 1000, 1000, 1000);
    // 8. Range / 206 -> skip
    step_ctx(replay, "range 206", s, compress_subject::ResponseContext {
        is_range_or_206: true,
        ..
    });
    step_eval(replay, "eval range 206", s, 1000, 1000, 1000);
    // 9. Bodyless / HEAD -> skip
    step_ctx(replay, "bodyless", s, compress_subject::ResponseContext {
        is_bodyless_status_or_head: true,
        ..
    });
    step_eval(replay, "eval bodyless", s, 1000, 1000, 1000);
}

fn trace_hint_and_metadata_cases(replay: i64, s: compress_subject::CompressSubject&) {
    // H1. X-Compress-Hint: off blocks compressible MIME (active route strips hint)
    step_ctx(replay, "hint off ctx", s, compress_subject::ResponseContext {
    });
    step_hint(replay, "hint off", s, 1, false, false);
    step_eval(replay, "eval hint off", s, 1000, 1000, 1000);

    // H2. X-Compress-Hint: on forces compression on non-compressible MIME
    step_ctx(replay, "hint on non-comp ctx", s, compress_subject::ResponseContext {
        mime_compressible: false,
        ..
    });
    step_hint(replay, "hint on", s, 2, false, false);
    step_eval(replay, "eval hint on non-comp", s, 1000, 1000, 1000);

    // H3. X-Compress-Hint: gzip overrides br > zstd > gzip
    step_hint(replay, "hint gzip", s, 3, false, false);
    step_eval(replay, "eval hint gzip", s, 1000, 1000, 1000);

    // H4. X-Compress-Hint: br rejected when client only accepts gzip
    step_hint(replay, "hint br", s, 4, false, false);
    step_eval(replay, "eval hint br no ae", s, 0, 0, 1000);

    // H5. X-Compress-Hint: zstd + weak ETag preserved + Vary deduped
    step_hint(replay, "hint zstd weak vary", s, 5, true, true);
    step_eval(replay, "eval hint zstd weak vary", s, 1000, 1000, 1000);

    // H6. compress: OFF leaves hint untouched (zero-scan)
    step_child_policy(replay, "child off", s, compress_subject::PolicyState {
        br: false,
        zstd: false,
        gzip: false,
        min_size: 256,
    });
    step_hint(replay, "hint on disabled", s, 2, false, false);
    step_eval(replay, "eval disabled zero scan", s, 1000, 1000, 1000);

    // Reset hint/metadata to default for downstream traces
    step_hint(replay, "reset hint", s, 0, false, false);
}

fn trace_all(replay: i64, s: compress_subject::CompressSubject&) {
    trace_eval_cases(replay, s);
    trace_hint_and_metadata_cases(replay, s);
    // 10. Child override does not leak to sibling
    step_global(replay, "global all", s, compress_subject::PolicyState {
        br: true,
        zstd: true,
        gzip: true,
        min_size: 256
    });
    step_child_policy(
        replay,
        "child gzip only",
        s,
        compress_subject::PolicyState {
            br: false,
            zstd: false,
            gzip: true,
            min_size: 512
        },
    );
    step_ctx(replay, "normal ctx", s, compress_subject::ResponseContext {
    });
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

    var s = compress_subject::CompressSubject {
    };
    compress_subject::init_subject(s, fault);
    defer compress_subject::cleanup_subject(s);
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    trace_all(replay, s);

    print("compression saul replay passed (fault=", fault, ")\n");
}
