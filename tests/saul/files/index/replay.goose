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

fn finish(replay: i64, name: u8[:], s: index_search_subject::IndexSubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = index_search_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("index search mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_trace(bundle: i64, s: index_search_subject::IndexSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "IndexSearch");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let init_snap = index_search_subject::snapshot(s, true);
    assert(saul::replay_finish_init(replay, init_snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply, " snap=", init_snap, "\n");
        assert(false);
    }
    return replay;
}

fn trace_full(bundle: i64, fault: i64) {
    var s = index_search_subject::IndexSubject {
    };
    index_search_subject::init_subject(s, fault);
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    // 1. Regular file request -> zero probes
    begin(replay, "{\"name\":\"request_child\",\"args\":[false,false,false]}");
    finish(replay, "regular file zero probes", s, index_search_subject::request_child(s, false, false, false));

    // 2. Set fs: index.html=Regular, index.htm=Regular, index.txt=Missing
    begin(replay, "{\"name\":\"set_fs\",\"args\":[1,1,0]}");
    finish(replay, "set_fs both regular", s, index_search_subject::set_fs(s, 1, 1, 0));

    // 3. Directory without slash -> redirect before probe
    begin(replay, "{\"name\":\"request_child\",\"args\":[true,false,false]}");
    finish(replay, "redirect before probe", s, index_search_subject::request_child(s, true, false, false));

    // 4. Directory with slash -> first candidate (1) wins
    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,false]}");
    finish(replay, "first regular wins", s, index_search_subject::request_child(s, true, true, false));

    // 5. HEAD preserves resolution
    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,true]}");
    finish(replay, "HEAD parity", s, index_search_subject::request_child(s, true, true, true));

    // 6. Set fs: index.html=Directory(2), index.htm=Symlink(3), index.txt=Regular(1)
    begin(replay, "{\"name\":\"set_fs\",\"args\":[2,3,1]}");
    finish(replay, "set_fs dir+symlink+reg", s, index_search_subject::set_fs(s, 2, 3, 1));

    // 7. Directory & symlink skipped -> DeclinedOr404
    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,false]}");
    finish(replay, "skip dir and symlink", s, index_search_subject::request_child(s, true, true, false));

    // 8. Enable dirlisting -> ServedListing(3)
    begin(replay, "{\"name\":\"set_child_dirlist\",\"args\":[true]}");
    finish(replay, "enable dirlist", s, index_search_subject::set_child_dirlist(s, true));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,false]}");
    finish(replay, "dirlist fallback", s, index_search_subject::request_child(s, true, true, false));

    // 9. Child override to [3] isolates sibling
    begin(replay, "{\"name\":\"set_child_index\",\"args\":[1,3,0]}");
    finish(replay, "child override [3]", s, index_search_subject::set_child_index(s, 1, 3, 0));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,false]}");
    finish(replay, "child serves 3", s, index_search_subject::request_child(s, true, true, false));

    begin(replay, "{\"name\":\"request_sibling_dir\",\"args\":[]}");
    finish(replay, "sibling isolated", s, index_search_subject::request_sibling_dir(s));

    // 10. Empty list disables index search (0 probes)
    begin(replay, "{\"name\":\"set_fs\",\"args\":[1,1,1]}");
    finish(replay, "set_fs all regular", s, index_search_subject::set_fs(s, 1, 1, 1));

    begin(replay, "{\"name\":\"set_child_index\",\"args\":[0,0,0]}");
    finish(replay, "child empty disable", s, index_search_subject::set_child_index(s, 0, 0, 0));

    begin(replay, "{\"name\":\"request_child\",\"args\":[true,true,false]}");
    finish(replay, "empty list zero probes", s, index_search_subject::request_child(s, true, true, false));

    // 11. Invalid candidate names rejected
    begin(replay, "{\"name\":\"set_child_index\",\"args\":[3,1,2]}");
    finish(replay, "reject len > 2", s, index_search_subject::set_child_index(s, 3, 1, 2));

    begin(replay, "{\"name\":\"set_child_index\",\"args\":[1,0,0]}");
    finish(replay, "reject c0 == 0", s, index_search_subject::set_child_index(s, 1, 0, 0));
}

fn::main() {
    let fault = index_search_subject::ACTIVE_FAULT;
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/files/index/IndexSearch.laws.saul", laws));
    assert(read_file("proofs/files/index/IndexSearch.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "IndexSearch",
        laws_name: "files/index/IndexSearch.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "files/index/IndexSearch.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    trace_full(bundle, fault);
}
