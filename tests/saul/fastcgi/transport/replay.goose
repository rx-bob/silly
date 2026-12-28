import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import .subject;

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish_exchange(
    replay: i64,
    name: u8[:],
    s: fastcgi_transport_subject::ExchangeSubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = fastcgi_transport_subject::snapshot_exchange(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("exchange mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn finish_pool(
    replay: i64,
    name: u8[:],
    s: fastcgi_transport_subject::PoolSubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = fastcgi_transport_subject::snapshot_pool(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("pool mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_exchange(
    bundle: i64,
    s: fastcgi_transport_subject::ExchangeSubject&,
) -> i64 {
    let replay = saul::replay_start(bundle, "FastCgiExchange");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = fastcgi_transport_subject::snapshot_exchange(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init exchange mismatch: ", reply, "\n");
        assert(false);
    }
    return replay;
}

fn start_pool(
    bundle: i64,
    s: fastcgi_transport_subject::PoolSubject&,
) -> i64 {
    let replay = saul::replay_start(bundle, "FastCgiIdlePool");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = fastcgi_transport_subject::snapshot_pool(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init pool mismatch: ", reply, "\n");
        assert(false);
    }
    return replay;
}

fn trace_exchange(bundle: i64, fault: i64) {
    var s = fastcgi_transport_subject::ExchangeSubject {
        fault: fault
    };
    let r1 = start_exchange(bundle, s);
    begin(r1, "{\"name\":\"begin_exchange\",\"args\":[true]}");
    fastcgi_transport_subject::begin_exchange(s, true);
    finish_exchange(r1, "begin clean", s, true);

    begin(r1, "{\"name\":\"recv_stderr\",\"args\":[]}");
    fastcgi_transport_subject::recv_stderr(s, "warn: test");
    finish_exchange(r1, "stderr preserves state", s, true);

    begin(r1, "{\"name\":\"recv_head\",\"args\":[false,true,0,false]}");
    fastcgi_transport_subject::recv_head(
        s,
        "Location: /next\r\n\r\n",
        false,
    );
    finish_exchange(r1, "location default 302", s, true);

    begin(r1, "{\"name\":\"recv_stdout\",\"args\":[true]}");
    fastcgi_transport_subject::recv_stdout_eof(s);
    finish_exchange(r1, "stdout eof", s, true);

    begin(r1, "{\"name\":\"recv_end_request\",\"args\":[0]}");
    fastcgi_transport_subject::recv_end_request(s, 0);
    finish_exchange(r1, "clean end", s, true);
    saul::replay_free(r1);

    var s2 = fastcgi_transport_subject::ExchangeSubject {
        fault: fault
    };
    let r2 = start_exchange(bundle, s2);
    begin(r2, "{\"name\":\"begin_exchange\",\"args\":[true]}");
    fastcgi_transport_subject::begin_exchange(s2, true);
    finish_exchange(r2, "begin early", s2, true);

    begin(r2, "{\"name\":\"recv_head\",\"args\":[true,false,200,true]}");
    fastcgi_transport_subject::recv_head(
        s2,
        "Status: 200 OK\r\n\r\n",
        true,
    );
    finish_exchange(r2, "early response keeps input", s2, true);

    begin(r2, "{\"name\":\"io_eof\",\"args\":[]}");
    fastcgi_transport_subject::io_eof(s2);
    finish_exchange(r2, "reuse without clean end", s2, true);
    saul::replay_free(r2);
}

fn trace_exchange_errors(bundle: i64, fault: i64) {

    var s3 = fastcgi_transport_subject::ExchangeSubject {
        fault: fault
    };
    let r3 = start_exchange(bundle, s3);
    begin(r3, "{\"name\":\"begin_exchange\",\"args\":[false]}");
    fastcgi_transport_subject::begin_exchange(s3, false);
    finish_exchange(r3, "begin eof", s3, true);

    begin(r3, "{\"name\":\"io_eof\",\"args\":[]}");
    fastcgi_transport_subject::io_eof(s3);
    finish_exchange(r3, "eof before head 502", s3, true);
    saul::replay_free(r3);

    var s4 = fastcgi_transport_subject::ExchangeSubject {
        fault: fault
    };
    let r4 = start_exchange(bundle, s4);
    begin(r4, "{\"name\":\"begin_exchange\",\"args\":[false]}");
    fastcgi_transport_subject::begin_exchange(s4, false);
    finish_exchange(r4, "begin timeout", s4, true);

    begin(r4, "{\"name\":\"io_timeout\",\"args\":[]}");
    fastcgi_transport_subject::io_timeout(s4);
    finish_exchange(r4, "timeout before head 504", s4, true);
    saul::replay_free(r4);

    var s5 = fastcgi_transport_subject::ExchangeSubject {
        fault: fault
    };
    let r5 = start_exchange(bundle, s5);
    begin(r5, "{\"name\":\"begin_exchange\",\"args\":[true]}");
    fastcgi_transport_subject::begin_exchange(s5, true);
    finish_exchange(r5, "begin bad proto", s5, true);

    begin(r5, "{\"name\":\"recv_head\",\"args\":[true,false,200,false]}");
    fastcgi_transport_subject::recv_head(
        s5,
        "Status: 200 OK\r\n\r\n",
        false,
    );
    finish_exchange(r5, "head bad proto", s5, true);

    begin(r5, "{\"name\":\"recv_end_request\",\"args\":[1]}");
    fastcgi_transport_subject::recv_end_request(s5, 1);
    finish_exchange(r5, "bad protocol status", s5, true);
    saul::replay_free(r5);
}

fn trace_pool(bundle: i64, fault: i64) {
    var s = fastcgi_transport_subject::PoolSubject {
        fault: fault
    };
    let r = start_pool(bundle, s);

    begin(r, "{\"name\":\"put_idle\",\"args\":[1,0,true]}");
    fastcgi_transport_subject::put_idle(s, 1, 0, true);
    finish_pool(r, "zero keepalive", s, true);

    begin(r, "{\"name\":\"put_idle\",\"args\":[1,1000,true]}");
    fastcgi_transport_subject::put_idle(s, 1, 1000, true);
    finish_pool(r, "put peer 1", s, true);

    begin(r, "{\"name\":\"take_idle\",\"args\":[2,false]}");
    fastcgi_transport_subject::take_idle(s, 2, false);
    finish_pool(r, "stale peer", s, true);

    begin(r, "{\"name\":\"take_idle\",\"args\":[1,true]}");
    fastcgi_transport_subject::take_idle(s, 1, true);
    finish_pool(r, "expired socket", s, true);

    begin(r, "{\"name\":\"shutdown\",\"args\":[]}");
    fastcgi_transport_subject::shutdown_pool(s);
    finish_pool(r, "shutdown", s, true);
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
        laws_name: "fastcgi/transport/FastCgiTransport.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "fastcgi/transport/FastCgiTransport.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    return bundle;
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/fastcgi/transport/FastCgiTransport.laws.saul", laws));
    assert(read_file("proofs/fastcgi/transport/FastCgiTransport.proof.saul", proof));

    let ex_bundle = open_bundle(laws, proof, "FastCgiExchange");
    defer saul::bundle_free(ex_bundle);
    let pool_bundle = open_bundle(laws, proof, "FastCgiIdlePool");
    defer saul::bundle_free(pool_bundle);

    let fault = fastcgi_transport_subject::ACTIVE_FAULT;
    trace_exchange(ex_bundle, fault);
    trace_exchange_errors(ex_bundle, fault);
    trace_pool(pool_bundle, fault);

    print("fastcgi transport saul replay passed\n");
}
