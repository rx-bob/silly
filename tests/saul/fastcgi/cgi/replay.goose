import client from "../../../../packages/client";
import quic from "../../../../packages/quic";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import silly_cgi from "../../../../cmd/silly-cgi";
import tls from "../../../../packages/tls";

import .subject;

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish_gw(
    replay: i64,
    name: u8[:],
    s: fastcgi_cgi_subject::GatewaySubject&,
    accepted: bool,
) {
    var reply: u8[>..] = [];
    let snap = fastcgi_cgi_subject::snapshot_gateway(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("gateway mismatch: ", name, " ", reply, "\n");
        assert(false);
    }
}

fn start_gw(
    bundle: i64,
    s: fastcgi_cgi_subject::GatewaySubject&,
) -> i64 {
    let replay = saul::replay_start(bundle, "CgiGateway");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    let snap = fastcgi_cgi_subject::snapshot_gateway(s, true);
    assert(saul::replay_finish_init(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("init gateway mismatch: ", reply, "\n");
        assert(false);
    }
    return replay;
}

fn trace_healthy(bundle: i64, fault: i64) {
    var s = fastcgi_cgi_subject::GatewaySubject {
        fault: fault,
    };
    let r = start_gw(bundle, s);
    begin(r, "{\"name\":\"configure\",\"args\":[1]}");
    fastcgi_cgi_subject::configure(s, 1);
    finish_gw(r, "configure", s, true);

    begin(r, "{\"name\":\"enqueue_waiter\",\"args\":[]}");
    fastcgi_cgi_subject::enqueue_request(s, false);
    finish_gw(r, "cap_overflow", s, true);

    begin(r, "{\"name\":\"promote_waiter\",\"args\":[]}");
    fastcgi_cgi_subject::promote_waiter(s);
    finish_gw(r, "promote_healthy", s, true);

    begin(r, "{\"name\":\"feed_headers\",\"args\":[true,false]}");
    fastcgi_cgi_subject::feed_headers(s, true, false);
    finish_gw(r, "feed_headers", s, true);

    begin(r, "{\"name\":\"finish_request\",\"args\":[200]}");
    fastcgi_cgi_subject::finish_request(s, 200);
    finish_gw(r, "finish_leaks_worker", s, true);

    begin(r, "{\"name\":\"drain\",\"args\":[]}");
    fastcgi_cgi_subject::drain(s);
    finish_gw(r, "drain_accepts", s, true);
    saul::replay_free(r);
}

fn trace_cap_and_waiter(bundle: i64, fault: i64) {
    var s = fastcgi_cgi_subject::GatewaySubject {
        fault: fault,
    };
    let r = start_gw(bundle, s);
    begin(r, "{\"name\":\"configure\",\"args\":[1]}");
    fastcgi_cgi_subject::configure(s, 1);
    finish_gw(r, "configure_cap", s, true);

    begin(r, "{\"name\":\"enqueue_waiter\",\"args\":[]}");
    fastcgi_cgi_subject::enqueue_request(s, false);
    finish_gw(r, "cap_overflow", s, true);

    begin(r, "{\"name\":\"promote_waiter\",\"args\":[]}");
    fastcgi_cgi_subject::promote_waiter(s);
    finish_gw(r, "promote_waiter", s, true);
    saul::replay_free(r);
}

fn trace_header_overflow(bundle: i64, fault: i64) {
    var s = fastcgi_cgi_subject::GatewaySubject {
        fault: fault,
    };
    let r = start_gw(bundle, s);
    begin(r, "{\"name\":\"configure\",\"args\":[1]}");
    fastcgi_cgi_subject::configure(s, 1);
    finish_gw(r, "configure_ovf", s, true);

    begin(r, "{\"name\":\"enqueue_waiter\",\"args\":[]}");
    fastcgi_cgi_subject::enqueue_request(s, false);
    finish_gw(r, "enqueue_ovf_wait", s, true);

    begin(r, "{\"name\":\"promote_waiter\",\"args\":[]}");
    fastcgi_cgi_subject::promote_waiter(s);
    finish_gw(r, "promote_ovf", s, true);

    begin(r, "{\"name\":\"feed_headers\",\"args\":[false,true]}");
    fastcgi_cgi_subject::feed_headers(s, false, true);
    finish_gw(r, "header_overflow_not_502", s, true);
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
        laws_name: "fastcgi/cgi/CgiGateway.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "fastcgi/cgi/CgiGateway.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    return bundle;
}

fn main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/fastcgi/cgi/CgiGateway.laws.saul", laws));
    assert(read_file("proofs/fastcgi/cgi/CgiGateway.proof.saul", proof));

    let bundle = open_bundle(laws, proof, "CgiGateway");
    defer saul::bundle_free(bundle);
    let f = fastcgi_cgi_subject::ACTIVE_FAULT;
    trace_healthy(bundle, f);
    trace_cap_and_waiter(bundle, f);
    trace_header_overflow(bundle, f);
    print("fastcgi cgi saul replay passed\n");
}
