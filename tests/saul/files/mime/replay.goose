import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish(replay: i64, name: u8[:], s: mime_database_subject::MimeSubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = mime_database_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("mime mismatch: ", name, " ", reply);
        assert(false);
    }
}

fn start_trace(bundle: i64, s: mime_database_subject::MimeSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "MimeDatabase");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let init_snap = mime_database_subject::snapshot(s, true);
    assert(saul::replay_finish_init(replay, init_snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply, " snap=", init_snap);
        assert(false);
    }
    return replay;
}

fn trace_full(bundle: i64, fault: i64) {
    var s = mime_database_subject::MimeSubject {
        fault: fault,
        ..
    };
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    // 1. Shipped defaults lookup (uppercase + lowercase)
    begin(replay, "{\"name\":\"lookup_child\",\"args\":[0,true]}");
    finish(replay, "default upper html", s, mime_database_subject::lookup_child(s, 0, true));

    // 2. Global add overrides slot 0 in all scopes
    begin(replay, "{\"name\":\"global_add\",\"args\":[0,3,true,1]}");
    finish(replay, "global_add s0", s, mime_database_subject::global_add(s, 0, 3, true, 1));

    // 3. Child add overrides metadata on slot 1, isolated from sibling
    begin(replay, "{\"name\":\"child_add\",\"args\":[1,4,false,1]}");
    finish(replay, "child_add s1", s, mime_database_subject::child_add(s, 1, 4, false, 1));

    // 4. Sibling lookup remains isolated
    begin(replay, "{\"name\":\"lookup_sibling\",\"args\":[1]}");
    finish(replay, "sibling s1 isolated", s, mime_database_subject::lookup_sibling(s, 1));

    // 5. Child setdefault updates fallback only
    begin(replay, "{\"name\":\"child_setdefault\",\"args\":[3,true,0]}");
    finish(replay, "child_setdefault", s, mime_database_subject::child_setdefault(s, 3, true, 0));

    // 6. Child remove slot 0 + fallback lookup
    begin(replay, "{\"name\":\"child_remove\",\"args\":[0]}");
    finish(replay, "child_remove s0", s, mime_database_subject::child_remove(s, 0));

    begin(replay, "{\"name\":\"lookup_child\",\"args\":[0,false]}");
    finish(replay, "fallback after remove", s, mime_database_subject::lookup_child(s, 0, false));

    // 7. Child settypes replaces inherited map while preserving default_type
    begin(replay, "{\"name\":\"child_settypes\",\"args\":[0,1,true,0]}");
    finish(replay, "child_settypes s0", s, mime_database_subject::child_settypes(s, 0, 1, true, 0));

    begin(replay, "{\"name\":\"lookup_child\",\"args\":[1,false]}");
    finish(replay, "fallback on cleared s1", s, mime_database_subject::lookup_child(s, 1, false));

    // 8. Rejected invalid inputs
    begin(replay, "{\"name\":\"child_add\",\"args\":[2,1,true,0]}");
    finish(replay, "reject slot > 1", s, mime_database_subject::child_add(s, 2, 1, true, 0));

    begin(replay, "{\"name\":\"child_add\",\"args\":[0,0,true,0]}");
    finish(replay, "reject media == 0", s, mime_database_subject::child_add(s, 0, 0, true, 0));
}

fn::main() {
    let fault = mime_database_subject::ACTIVE_FAULT;
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/files/mime/MimeDatabase.laws.saul", laws));
    assert(read_file("proofs/files/mime/MimeDatabase.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "MimeDatabase",
        laws_name: "files/mime/MimeDatabase.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "files/mime/MimeDatabase.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    trace_full(bundle, fault);
}
