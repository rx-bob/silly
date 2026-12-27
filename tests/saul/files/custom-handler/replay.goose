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

fn finish_prec(
    replay: i64,
    name: u8[:],
    s: custom_handler_subject::PrecedenceSubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = custom_handler_subject::snapshot_precedence(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("precedence mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn finish_split(
    replay: i64,
    name: u8[:],
    s: custom_handler_subject::SplitSubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = custom_handler_subject::snapshot_split(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("split mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_prec(bundle: i64, s: custom_handler_subject::PrecedenceSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "ExtensionPrecedence");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = custom_handler_subject::snapshot_precedence(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init precedence mismatch: ", reply, " snap=", snap, "\n");
        assert(false);
    }
    return replay;
}

fn start_split(bundle: i64, s: custom_handler_subject::SplitSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "ScriptPathSplit");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = custom_handler_subject::snapshot_split(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init split mismatch: ", reply, " snap=", snap, "\n");
        assert(false);
    }
    return replay;
}

fn trace_precedence(bundle: i64, fault: i64) {
    var s = custom_handler_subject::PrecedenceSubject {
        fault: fault,
    };
    let replay = start_prec(bundle, s);
    defer saul::replay_free(replay);

    begin(replay, "{\"name\":\"set_rule\",\"args\":[0,3,1]}");
    finish_prec(replay, "global default static", s, custom_handler_subject::set_rule(s, 0, 3, 1));

    begin(replay, "{\"name\":\"set_rule\",\"args\":[1,1,2]}");
    finish_prec(replay, "host php dynamic", s, custom_handler_subject::set_rule(s, 1, 1, 2));

    begin(replay, "{\"name\":\"resolve_path\",\"args\":[1]}");
    finish_prec(replay, "exact php beats default", s, custom_handler_subject::resolve_path(s, 1));

    begin(replay, "{\"name\":\"set_rule\",\"args\":[2,1,2]}");
    finish_prec(replay, "path php dynamic", s, custom_handler_subject::set_rule(s, 2, 1, 2));

    begin(replay, "{\"name\":\"mime_clear\",\"args\":[2,1]}");
    finish_prec(replay, "mime clear php", s, custom_handler_subject::mime_clear(s, 2, 1));

    begin(replay, "{\"name\":\"set_path_env\",\"args\":[1]}");
    finish_prec(replay, "set path env", s, custom_handler_subject::set_path_env(s, 1));

    begin(replay, "{\"name\":\"set_ext_env\",\"args\":[1]}");
    finish_prec(replay, "ext env overlay", s, custom_handler_subject::set_ext_env(s, 1));

    begin(replay, "{\"name\":\"set_rule\",\"args\":[2,4,1]}");
    finish_prec(replay, "reject invalid selector", s, custom_handler_subject::set_rule(s, 2, 4, 1));
}

fn trace_split(bundle: i64, fault: i64) {
    var s = custom_handler_subject::SplitSubject {
        fault: fault,
        has_dynamic: true,
    };
    let replay = start_split(bundle, s);
    defer saul::replay_free(replay);

    begin(replay, "{\"name\":\"set_dynamic\",\"args\":[false]}");
    finish_split(replay, "disable dynamic", s, custom_handler_subject::set_dynamic(s, false));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[1,0,0]}");
    finish_split(replay, "disabled zero probes", s, custom_handler_subject::dispatch(s, 1, 0, 0));

    begin(replay, "{\"name\":\"set_dynamic\",\"args\":[true]}");
    finish_split(replay, "enable dynamic", s, custom_handler_subject::set_dynamic(s, true));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[1,0,0]}");
    finish_split(replay, "exact dynamic", s, custom_handler_subject::dispatch(s, 1, 0, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[1,2,0]}");
    finish_split(replay, "prefix path_info", s, custom_handler_subject::dispatch(s, 1, 2, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[1,1,0]}");
    finish_split(replay, "trailing slash root", s, custom_handler_subject::dispatch(s, 1, 1, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[1,0,2]}");
    finish_split(replay, "dynamic POST allowed", s, custom_handler_subject::dispatch(s, 1, 0, 2));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[2,0,2]}");
    finish_split(replay, "static POST 405", s, custom_handler_subject::dispatch(s, 2, 0, 2));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[2,2,0]}");
    finish_split(replay, "static prefix decline", s, custom_handler_subject::dispatch(s, 2, 2, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[6,0,0]}");
    finish_split(replay, "symlink 403", s, custom_handler_subject::dispatch(s, 6, 0, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[3,6,0]}");
    finish_split(replay, "dir redirect", s, custom_handler_subject::dispatch(s, 3, 6, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[5,7,0]}");
    finish_split(replay, "index.php dynamic", s, custom_handler_subject::dispatch(s, 5, 7, 0));

    begin(replay, "{\"name\":\"dispatch\",\"args\":[7,0,0]}");
    finish_split(replay, "sidecar excluded", s, custom_handler_subject::dispatch(s, 7, 0, 0));
}

fn open_bundle(laws: const u8[:], proof: const u8[:], machine: const u8[:]) -> i64 {
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: machine,
        laws_name: "files/custom-handler/ExtensionHandlers.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "files/custom-handler/ExtensionHandlers.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    return bundle;
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/files/custom-handler/ExtensionHandlers.laws.saul", laws));
    assert(read_file("proofs/files/custom-handler/ExtensionHandlers.proof.saul", proof));

    let prec_bundle = open_bundle(laws, proof, "ExtensionPrecedence");
    defer saul::bundle_free(prec_bundle);
    trace_precedence(prec_bundle, custom_handler_subject::ACTIVE_FAULT);

    let split_bundle = open_bundle(laws, proof, "ScriptPathSplit");
    defer saul::bundle_free(split_bundle);
    trace_split(split_bundle, custom_handler_subject::ACTIVE_FAULT);
    print("custom handler saul replay passed\n");
}
