import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quic from "../../../../packages/quic";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import .subject;

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish_process(
    replay: i64,
    name: u8[:],
    s: fastcgi_managed_subject::ProcessSubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = fastcgi_managed_subject::snapshot_process(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("process mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn finish_env(
    replay: i64,
    name: u8[:],
    s: fastcgi_managed_subject::EnvSubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = fastcgi_managed_subject::snapshot_env(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("env mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_process(
    bundle: i64,
    s: fastcgi_managed_subject::ProcessSubject&,
) -> i64 {
    let replay = saul::replay_start(bundle, "FastCgiProcessManager");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = fastcgi_managed_subject::snapshot_process(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init process mismatch: ", reply, "\n");
        assert(false);
    }
    return replay;
}

fn start_env(
    bundle: i64,
    s: fastcgi_managed_subject::EnvSubject&,
) -> i64 {
    let replay = saul::replay_start(bundle, "FastCgiEnvSelection");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = fastcgi_managed_subject::snapshot_env(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init env mismatch: ", reply, "\n");
        assert(false);
    }
    return replay;
}

fn trace_invalid_user(bundle: i64, fault: i64) {
    var s = fastcgi_managed_subject::ProcessSubject {
        fault: fault,
    };
    let r = start_process(bundle, s);
    begin(r, "{\"name\":\"validate_users\",\"args\":[1,false,false]}");
    fastcgi_managed_subject::validate_users(s, 1, false, false);
    finish_process(r, "invalid_user_spawns", s, true);
    saul::replay_free(r);
}

fn trace_healthy_two_slot(bundle: i64, fault: i64) {
    var s = fastcgi_managed_subject::ProcessSubject {
        fault: fault,
    };
    let r = start_process(bundle, s);
    begin(r, "{\"name\":\"validate_users\",\"args\":[2,false,true]}");
    fastcgi_managed_subject::validate_users(s, 2, false, true);
    finish_process(r, "validate healthy", s, true);

    begin(r, "{\"name\":\"start_slot\",\"args\":[true,true,true,true]}");
    fastcgi_managed_subject::start_pool(s, "sleep 10", "sleep 10", 2, true);
    finish_process(r, "start healthy two slot", s, true);

    begin(r, "{\"name\":\"stop_and_cleanup\",\"args\":[false]}");
    fastcgi_managed_subject::stop_and_cleanup(s, false);
    finish_process(r, "stop_leaks_zombie", s, true);
    saul::replay_free(r);
}

fn trace_partial_fail(bundle: i64, fault: i64) {
    var s = fastcgi_managed_subject::ProcessSubject {
        fault: fault,
    };
    let r = start_process(bundle, s);
    begin(r, "{\"name\":\"validate_users\",\"args\":[2,false,true]}");
    fastcgi_managed_subject::validate_users(s, 2, false, true);
    finish_process(r, "validate partial", s, true);

    begin(r, "{\"name\":\"start_slot\",\"args\":[true,false,true,true]}");
    fastcgi_managed_subject::start_pool(s, "sleep 10", "false", 2, true);
    finish_process(r, "partial_fail_rollback", s, true);
    saul::replay_free(r);
}

fn trace_late_fail_and_root(bundle: i64, fault: i64) {
    var s1 = fastcgi_managed_subject::ProcessSubject {
        fault: fault,
    };
    let r1 = start_process(bundle, s1);
    begin(r1, "{\"name\":\"validate_users\",\"args\":[1,false,true]}");
    fastcgi_managed_subject::validate_users(s1, 1, false, true);
    finish_process(r1, "validate late", s1, true);

    begin(r1, "{\"name\":\"start_slot\",\"args\":[true,true,true,true]}");
    fastcgi_managed_subject::start_pool(s1, "sleep 10", "", 1, true);
    finish_process(r1, "start late", s1, true);

    begin(r1, "{\"name\":\"fail_startup\",\"args\":[]}");
    fastcgi_managed_subject::fail_startup(s1);
    finish_process(r1, "late startup rollback", s1, true);
    saul::replay_free(r1);

    var s2 = fastcgi_managed_subject::ProcessSubject {
        fault: fault,
    };
    let r2 = start_process(bundle, s2);
    begin(r2, "{\"name\":\"validate_users\",\"args\":[1,true,true]}");
    fastcgi_managed_subject::validate_users(s2, 1, true, true);
    finish_process(r2, "validate root", s2, true);

    begin(r2, "{\"name\":\"start_slot\",\"args\":[true,true,true,false]}");
    fastcgi_managed_subject::start_pool(s2, "sleep 10", "", 1, false);
    finish_process(r2, "root_child_not_dropped", s2, true);
    saul::replay_free(r2);
}

fn trace_env_selection(bundle: i64, fault: i64) {
    var s = fastcgi_managed_subject::EnvSubject {
        fault: fault,
    };
    let r = start_env(bundle, s);

    begin(r, "{\"name\":\"resolve\",\"args\":[false,true,false,false,false,false,false]}");
    fastcgi_managed_subject::resolve_env(s, false, true, false, false, false);
    finish_env(r, "off_sends_delegated_uri", s, true);

    begin(r, "{\"name\":\"resolve\",\"args\":[true,true,false,false,false,false,false]}");
    fastcgi_managed_subject::resolve_env(s, true, true, false, false, false);
    finish_env(r, "on_sends_original_host", s, true);

    begin(r, "{\"name\":\"resolve\",\"args\":[false,false,true,true,false,false,false]}");
    fastcgi_managed_subject::resolve_env(s, false, false, true, true, false);
    finish_env(r, "file_dir_beats_doc_root", s, true);

    begin(r, "{\"name\":\"resolve\",\"args\":[true,true,false,false,true,true,true]}");
    fastcgi_managed_subject::resolve_env(s, true, true, false, false, true);
    finish_env(r, "setenv overrides", s, true);

    saul::replay_free(r);
}

fn open_bundle(
    laws: const u8[:],
    proof: const u8[:],
    machine: const u8[:],
) -> i64 {
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: machine,
        laws_name: "fastcgi/managed/FastCgiManaged.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "fastcgi/managed/FastCgiManaged.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    return bundle;
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/fastcgi/managed/FastCgiManaged.laws.saul", laws));
    assert(read_file("proofs/fastcgi/managed/FastCgiManaged.proof.saul", proof));

    let proc_bundle = open_bundle(laws, proof, "FastCgiProcessManager");
    defer saul::bundle_free(proc_bundle);
    let env_bundle = open_bundle(laws, proof, "FastCgiEnvSelection");
    defer saul::bundle_free(env_bundle);

    let fault = fastcgi_managed_subject::ACTIVE_FAULT;
    trace_invalid_user(proc_bundle, fault);
    trace_healthy_two_slot(proc_bundle, fault);
    trace_partial_fail(proc_bundle, fault);
    trace_late_fail_and_root(proc_bundle, fault);
    trace_env_selection(env_bundle, fault);

    print("fastcgi managed saul replay passed\n");
}
