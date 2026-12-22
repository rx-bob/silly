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

fn finish(replay: i64, name: u8[:], s: sidecar_subject::SidecarSubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = sidecar_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("sidecar replay mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_trace(bundle: i64, s: sidecar_subject::SidecarSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "SidecarNegotiation");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let init_snap = sidecar_subject::snapshot(s, true);
    assert(saul::replay_finish_init(replay, init_snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply, " snap=", init_snap, "\n");
        assert(false);
    }
    return replay;
}

fn trace_full(bundle: i64, fault: i64) {
    var s = sidecar_subject::SidecarSubject {
    };
    sidecar_subject::init_subject(s, fault);
    defer sidecar_subject::cleanup_subject(s);
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    // 1. All fresh sidecars: br > .zst > .zstd > .gz
    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[1,1,1,1]}");
    finish(replay, "set all fresh", s, sidecar_subject::set_sidecars(s, 1, 1, 1, 1));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,0,false,0]}");
    finish(replay, "br wins over zstd and gz", s, sidecar_subject::request_child(s, true, true, true, true, 0, false, 0));

    // 2. Encoding-specific ETag + If-None-Match (304 on br, 200 on identity)
    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,4,false,0]}");
    finish(replay, "inm br 304", s, sidecar_subject::request_child(s, true, true, true, true, 4, false, 0));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,1,false,0]}");
    finish(replay, "inm identity mismatch 200", s, sidecar_subject::request_child(s, true, true, true, true, 1, false, 0));

    // 3. Range + If-Range (206 on match, 200 on mismatch)
    begin(replay, "{\"name\":\"request_child\",\"args\":[true,false,false,true,0,true,4]}");
    finish(replay, "if-range br match 206", s, sidecar_subject::request_child(s, true, false, false, true, 0, true, 4));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,false,false,true,0,true,1]}");
    finish(replay, "if-range identity mismatch 200", s, sidecar_subject::request_child(s, true, false, false, true, 0, true, 1));

    // 4. .zst preferred over .zstd when br excluded
    begin(replay, "{\"name\":\"request_child\",\"args\":[false,true,true,true,0,false,0]}");
    finish(replay, "zst wins over zstd", s, sidecar_subject::request_child(s, false, true, true, true, 0, false, 0));

    // 5. Stale .br + missing .zst cascades to .zstd
    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[2,0,1,1]}");
    finish(replay, "stale br + zstd", s, sidecar_subject::set_sidecars(s, 2, 0, 1, 1));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,0,false,0]}");
    finish(replay, "stale br cascades to zstd", s, sidecar_subject::request_child(s, true, true, true, true, 0, false, 0));

    // 6. Symlink/dir .br rejected, cascades to gz
    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[3,0,0,1]}");
    finish(replay, "dir br + gz", s, sidecar_subject::set_sidecars(s, 3, 0, 0, 1));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,0,false,0]}");
    finish(replay, "dir br cascades to gz", s, sidecar_subject::request_child(s, true, true, true, true, 0, false, 0));

    // 7. Non-compressible MIME -> 0 probes
    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[1,1,1,1]}");
    finish(replay, "restore fresh", s, sidecar_subject::set_sidecars(s, 1, 1, 1, 1));

    begin(replay, "{\"name\":\"set_mime_compressible\",\"args\":[false]}");
    finish(replay, "mime non-compressible", s, sidecar_subject::set_mime_compressible(s, false));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,0,false,0]}");
    finish(replay, "non-compressible zero probes", s, sidecar_subject::request_child(s, true, true, true, true, 0, false, 0));

    begin(replay, "{\"name\":\"set_mime_compressible\",\"args\":[true]}");
    finish(replay, "mime compressible", s, sidecar_subject::set_mime_compressible(s, true));

    // 8. Child disable isolates sibling
    begin(replay, "{\"name\":\"set_child_enabled\",\"args\":[false]}");
    finish(replay, "child off", s, sidecar_subject::set_child_enabled(s, false));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true,true,0,false,0]}");
    finish(replay, "child off zero probes", s, sidecar_subject::request_child(s, true, true, true, true, 0, false, 0));

    begin(replay, "{\"name\":\"request_sibling\",\"args\":[true,true,true]}");
    finish(replay, "sibling still on", s, sidecar_subject::request_sibling(s, true, true, true));
}

fn::main() {
    let fault = sidecar_subject::ACTIVE_FAULT;
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/files/sidecars/SidecarNegotiation.laws.saul", laws));
    assert(read_file("proofs/files/sidecars/SidecarNegotiation.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "SidecarNegotiation",
        laws_name: "files/sidecars/SidecarNegotiation.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "files/sidecars/SidecarNegotiation.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    trace_full(bundle, fault);
    print("sidecar negotiation replay passed (fault=", fault, ")\n");
}
