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

fn step_child(replay: i64, name: u8[:], s: sidecar_subject::SidecarSubject&,
    args: sidecar_subject::RequestArgs) {
        let br_s = if args.ae_br {
            "true"
        } else {
            "false"
        };
        let zstd_s = if args.ae_zstd {
            "true"
        } else {
            "false"
        };
        let gz_s = if args.ae_gz {
            "true"
        } else {
            "false"
        };
        let id_s = if args.ae_identity {
            "true"
        } else {
            "false"
        };
        let rng_s = if args.is_range {
            "true"
        } else {
            "false"
        };
        let input = str(
            "{\"name\":\"request_child\",\"args\":[",
            br_s, ",", zstd_s, ",", gz_s, ",", id_s, ",",
            args.inm_enc, ",", rng_s, ",", args.if_range_enc, "]}"
        );
        begin(replay, input);
        finish(replay, name, s, sidecar_subject::request_child(s, args));
    }

fn trace_negotiation_steps(replay: i64, s: sidecar_subject::SidecarSubject&) {
    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[1,1,1,1]}");
    finish(replay, "set all fresh", s, sidecar_subject::set_sidecars(s, 1, 1, 1, 1));

    step_child(replay, "br wins over zstd and gz", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        ..
    });

    step_child(replay, "inm br 304", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        inm_enc: 4,
        ..
    });

    step_child(replay, "inm identity mismatch 200", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        inm_enc: 1,
        ..
    });

    step_child(replay, "if-range br match 206", s, sidecar_subject::RequestArgs {
        ae_br: true,
        is_range: true,
        if_range_enc: 4,
        ..
    });

    step_child(replay, "if-range identity mismatch 200", s, sidecar_subject::RequestArgs {
        ae_br: true,
        is_range: true,
        if_range_enc: 1,
        ..
    });

    step_child(replay, "zst wins over zstd", s, sidecar_subject::RequestArgs {
        ae_zstd: true,
        ae_gz: true,
        ..
    });
}

fn trace_cascade_and_policy_steps(replay: i64, s: sidecar_subject::SidecarSubject&) {
    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[2,0,1,1]}");
    finish(replay, "stale br + zstd", s, sidecar_subject::set_sidecars(s, 2, 0, 1, 1));

    step_child(replay, "stale br cascades to zstd", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        ..
    });

    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[3,0,0,1]}");
    finish(replay, "dir br + gz", s, sidecar_subject::set_sidecars(s, 3, 0, 0, 1));

    step_child(replay, "dir br cascades to gz", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        ..
    });

    begin(replay, "{\"name\":\"set_sidecars\",\"args\":[1,1,1,1]}");
    finish(replay, "restore fresh", s, sidecar_subject::set_sidecars(s, 1, 1, 1, 1));

    begin(replay, "{\"name\":\"set_mime_compressible\",\"args\":[false]}");
    finish(replay, "mime non-compressible", s, sidecar_subject::set_mime_compressible(s, false));

    step_child(replay, "non-compressible zero probes", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        ..
    });

    begin(replay, "{\"name\":\"set_mime_compressible\",\"args\":[true]}");
    finish(replay, "mime compressible", s, sidecar_subject::set_mime_compressible(s, true));

    begin(replay, "{\"name\":\"set_child_enabled\",\"args\":[false]}");
    finish(replay, "child off", s, sidecar_subject::set_child_enabled(s, false));

    step_child(replay, "child off zero probes", s, sidecar_subject::RequestArgs {
        ae_br: true,
        ae_zstd: true,
        ae_gz: true,
        ..
    });

    begin(replay, "{\"name\":\"request_sibling\",\"args\":[true,true,true]}");
    finish(replay, "sibling still on", s, sidecar_subject::request_sibling(s, true, true, true));
}

fn trace_full(bundle: i64, fault: i64) {
    var s = sidecar_subject::SidecarSubject {
    };
    sidecar_subject::init_subject(s, fault);
    defer sidecar_subject::cleanup_subject(s);
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    trace_negotiation_steps(replay, s);
    trace_cascade_and_policy_steps(replay, s);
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
