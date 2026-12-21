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

fn finish(replay: i64, name: u8[:], s: access_log_telemetry_subject::TelemetrySubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = access_log_telemetry_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("access-log-telemetry mismatch: ", name, " ", reply);
        assert(false);
    }
}

fn parse_fault() -> i64 {
    return access_log_telemetry_subject::ACTIVE_FAULT;
}

fn trace_narrow(bundle: i64, fault: i64) {
    let replay = saul::replay_start(bundle, "AccessLogTelemetry");
    assert(replay != 0);
    defer saul::replay_free(replay);

    var s = access_log_telemetry_subject::TelemetrySubject {
        fault: fault,
        ..
    };
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, access_log_telemetry_subject::snapshot(s, true), reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply);
        assert(false);
    }

    access_log_telemetry_subject::start(s, 1, "%m %s %b");
    begin(replay, str("{\"name\":\"start\",\"args\":[1,", s.capture_mask, "]}"));
    finish(replay, "narrow start", s, true);

    begin(replay, str("{\"name\":\"capture\",\"args\":[", silly::ACCESS_CAP_TIMING, "]}"));
    let cap_t = access_log_telemetry_subject::capture(s, silly::ACCESS_CAP_TIMING);
    finish(replay, "narrow capture timing", s, cap_t);

    begin(replay, str("{\"name\":\"capture\",\"args\":[", silly::ACCESS_CAP_TLS, "]}"));
    let cap_tls = access_log_telemetry_subject::capture(s, silly::ACCESS_CAP_TLS);
    finish(replay, "narrow capture tls", s, cap_tls);

    begin(replay, "{\"name\":\"reset\",\"args\":[]}");
    access_log_telemetry_subject::reset(s);
    finish(replay, "narrow reset", s, true);
}

fn trace_full_h1(replay: i64, s: access_log_telemetry_subject::TelemetrySubject&) {
    // Gen 1: H1 + TLS + rewrite + out-of-order clock rejection
    access_log_telemetry_subject::start(s, 1, "%m %s %b");
    begin(replay, str("{\"name\":\"start\",\"args\":[1,", s.capture_mask, "]}"));
    finish(replay, "h1 start", s, true);

    begin(replay, "{\"name\":\"freeze_original\",\"args\":[200,4]}");
    access_log_telemetry_subject::freeze_original(s, 200, 4);
    finish(replay, "h1 freeze", s, true);

    begin(replay, "{\"name\":\"rewrite_response\",\"args\":[304,6]}");
    let rew_ok = access_log_telemetry_subject::rewrite_response(s, 304, 6);
    finish(replay, "h1 rewrite", s, rew_ok);

    begin(replay, "{\"name\":\"record_timings\",\"args\":[100,90,120,150,200]}");
    let bad_clk = access_log_telemetry_subject::record_timings(s, 100, 90, 120, 150, 200);
    finish(replay, "h1 ooo clock", s, bad_clk);

    begin(replay, "{\"name\":\"record_timings\",\"args\":[100,110,120,150,200]}");
    let ok_clk = access_log_telemetry_subject::record_timings(s, 100, 110, 120, 150, 200);
    finish(replay, "h1 timings", s, ok_clk);

    begin(replay, "{\"name\":\"emit_proto\",\"args\":[0,0]}");
    access_log_telemetry_subject::emit_proto(s, 0, 0);
    finish(replay, "h1 emit", s, true);

    begin(replay, "{\"name\":\"reset\",\"args\":[]}");
    access_log_telemetry_subject::reset(s);
    finish(replay, "h1 reset", s, true);
}

fn trace_full_h2_h3(replay: i64, s: access_log_telemetry_subject::TelemetrySubject&) {
    // Gen 2: H2 + PRIORITY + proxy
    access_log_telemetry_subject::start(s, 2, "%m %s %b");
    begin(replay, str("{\"name\":\"start\",\"args\":[2,", s.capture_mask, "]}"));
    finish(replay, "h2 start", s, true);

    begin(replay, "{\"name\":\"record_proxy_bytes\",\"args\":[64,128,96,256]}");
    let p_ok = access_log_telemetry_subject::record_proxy_bytes(s, 64, 128, 96, 256);
    finish(replay, "h2 proxy", s, p_ok);

    begin(replay, "{\"name\":\"emit_proto\",\"args\":[0,0]}");
    access_log_telemetry_subject::emit_proto(s, 0, 0);
    finish(replay, "h2 emit", s, true);

    begin(replay, "{\"name\":\"reset\",\"args\":[]}");
    access_log_telemetry_subject::reset(s);
    finish(replay, "h2 reset", s, true);

    // Gen 3: H3 + QUIC + QPACK-blocked
    access_log_telemetry_subject::start(s, 3, "%m %s %b");
    begin(replay, str("{\"name\":\"start\",\"args\":[3,", s.capture_mask, "]}"));
    finish(replay, "h3 start", s, true);

    begin(replay, "{\"name\":\"emit_proto\",\"args\":[320,640]}");
    access_log_telemetry_subject::emit_proto(s, 320, 640);
    finish(replay, "h3 emit", s, true);

    begin(replay, "{\"name\":\"reset\",\"args\":[]}");
    access_log_telemetry_subject::reset(s);
    finish(replay, "h3 reset", s, true);
}

fn trace_full(bundle: i64, fault: i64) {
    let replay = saul::replay_start(bundle, "AccessLogTelemetry");
    assert(replay != 0);
    defer saul::replay_free(replay);

    var s = access_log_telemetry_subject::TelemetrySubject {
        fault: fault,
        ..
    };
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, access_log_telemetry_subject::snapshot(s, true), reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply);
        assert(false);
    }

    trace_full_h1(replay, s);
    trace_full_h2_h3(replay, s);
}

fn::main() {
    let fault = parse_fault();
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/observability/access-log-telemetry/AccessLogTelemetry.laws.saul", laws));
    assert(read_file("proofs/observability/access-log-telemetry/AccessLogTelemetry.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "AccessLogTelemetry",
        laws_name: "observability/access-log-telemetry/AccessLogTelemetry.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "observability/access-log-telemetry/AccessLogTelemetry.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);

    trace_narrow(bundle, fault);
    trace_full(bundle, fault);
}
