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

fn finish(replay: i64, name: u8[:], s: gunzip_subject::GunzipSubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = gunzip_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("gunzip replay mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_trace(bundle: i64, s: gunzip_subject::GunzipSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "CompressedOnlyGunzip");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let init_snap = gunzip_subject::snapshot(s, true);
    assert(saul::replay_finish_init(replay, init_snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply, " snap=", init_snap, "\n");
        assert(false);
    }
    return replay;
}

fn step_child(replay: i64, name: u8[:], s: gunzip_subject::GunzipSubject&, args: gunzip_subject::RequestArgs) {
    let input = str(
        "{\"name\":\"request_child\",\"args\":[",
        gunzip_subject::bstr(args.is_head), ",",
        gunzip_subject::bstr(args.ae_br), ",",
        gunzip_subject::bstr(args.ae_zstd), ",",
        gunzip_subject::bstr(args.ae_gz), ",",
        gunzip_subject::bstr(args.ae_identity), ",",
        gunzip_subject::bstr(args.inm_match), ",",
        gunzip_subject::bstr(args.is_range), "]}",
    );
    begin(replay, input);
    finish(replay, name, s, gunzip_subject::request_child(s, args));
}

fn step_sibling(replay: i64, name: u8[:], s: gunzip_subject::GunzipSubject&, br: bool, zst: bool, gz: bool) {
    let input = str(
        "{\"name\":\"request_sibling\",\"args\":[",
        gunzip_subject::bstr(br), ",",
        gunzip_subject::bstr(zst), ",",
        gunzip_subject::bstr(gz), "]}",
    );
    begin(replay, input);
    finish(replay, name, s, gunzip_subject::request_sibling(s, br, zst, gz));
}

struct FileState {
    orig: i64 = 0,
    br: i64 = 0,
    zst: i64 = 0,
    gz: i64 = 0,
}

fn step_files(replay: i64, name: u8[:], s: gunzip_subject::GunzipSubject&, fs: FileState) {
    let input = str(
        "{\"name\":\"set_files\",\"args\":[",
        fs.orig, ",", fs.br, ",", fs.zst, ",", fs.gz, "]}",
    );
    begin(replay, input);
    finish(replay, name, s, gunzip_subject::set_files(s, fs.orig, fs.br, fs.zst, fs.gz));
}

fn step_global(replay: i64, name: u8[:], s: gunzip_subject::GunzipSubject&, p: i64) {
    let input = str("{\"name\":\"set_global_policy\",\"args\":[", p, "]}");
    begin(replay, input);
    finish(replay, name, s, gunzip_subject::set_global_policy(s, p));
}

fn step_child_policy(replay: i64, name: u8[:], s: gunzip_subject::GunzipSubject&, p: i64) {
    let input = str("{\"name\":\"set_child_policy\",\"args\":[", p, "]}");
    begin(replay, input);
    finish(replay, name, s, gunzip_subject::set_child_policy(s, p));
}

fn run_trace(replay: i64, s: gunzip_subject::GunzipSubject&) {
    step_files(replay, "only_gz", s, FileState {
        gz: 1,
        ..
    });
    step_global(replay, "global_off", s, 0);
    step_child(replay, "off_no_fallback", s, gunzip_subject::RequestArgs {
        ae_gz: true,
        ..
    });

    step_global(replay, "global_on", s, 1);
    step_child(replay, "on_identity_404", s, gunzip_subject::RequestArgs {
        ..
    });
    step_child(replay, "on_gz_direct", s, gunzip_subject::RequestArgs {
        ae_gz: true,
        ..
    });

    step_child_policy(replay, "child_gunzip", s, 2);
    step_sibling(replay, "sibling_isolated_on", s, false, false, false);

    step_child(replay, "gunzip_direct_over_inflate", s, gunzip_subject::RequestArgs {
        ae_gz: true,
        ..
    });
    step_child(replay, "gunzip_inflate_identity", s, gunzip_subject::RequestArgs {
        ..
    });
    step_child(replay, "gunzip_head_no_inflate", s, gunzip_subject::RequestArgs {
        is_head: true,
        ..
    });
    step_child(replay, "gunzip_304_no_inflate", s, gunzip_subject::RequestArgs {
        inm_match: true,
        ..
    });
    step_child(replay, "gunzip_range_ignored", s, gunzip_subject::RequestArgs {
        is_range: true,
        ..
    });
    step_child(replay, "gunzip_406", s, gunzip_subject::RequestArgs {
        ae_identity: false,
        ..
    });

    step_files(replay, "non_enoent_orig", s, FileState {
        orig: 2,
        br: 1,
        gz: 1,
        ..
    });
    step_child(replay, "non_enoent_no_fallback", s, gunzip_subject::RequestArgs {
        ae_br: true,
        ..
    });

    step_files(replay, "corrupt_gz", s, FileState {
        gz: 3,
        ..
    });
    step_child(replay, "corrupt_gz_abort", s, gunzip_subject::RequestArgs {
        ..
    });
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/files/gunzip/CompressedOnlyGunzip.laws.saul", laws));
    assert(read_file("proofs/files/gunzip/CompressedOnlyGunzip.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "CompressedOnlyGunzip",
        laws_name: "files/gunzip/CompressedOnlyGunzip.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "files/gunzip/CompressedOnlyGunzip.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    var s = gunzip_subject::GunzipSubject {
    };
    gunzip_subject::init_subject(s, gunzip_subject::ACTIVE_FAULT);
    let replay = start_trace(bundle, s);
    run_trace(replay, s);
    saul::replay_free(replay);
    gunzip_subject::cleanup_subject(s);
    print("CompressedOnlyGunzip replay passed (fault=", gunzip_subject::ACTIVE_FAULT, ")\n");
}
