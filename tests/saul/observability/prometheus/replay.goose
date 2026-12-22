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

fn finish(replay: i64, name: u8[:], s: prometheus_export_subject::PromSubject&, accepted: bool) {
    var reply: u8[>..] = [];
    let snap = prometheus_export_subject::snapshot(s, accepted);
    assert(saul::replay_finish_action(replay, snap, reply));
    if saul::reply_status(reply, true) != 0 {
        print("prometheus mismatch: ", name, " ", reply);
        assert(false);
    }
}

fn start_trace(bundle: i64, s: prometheus_export_subject::PromSubject&) -> i64 {
    let replay = saul::replay_start(bundle, "PrometheusExport");
    assert(replay != 0);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, prometheus_export_subject::snapshot(s, true), reply));
    if saul::reply_status(reply, true) != 0 {
        print("init mismatch: ", reply);
        assert(false);
    }
    return replay;
}

fn trace_disabled(bundle: i64, fault: i64) {
    var s = prometheus_export_subject::PromSubject {
        fault: fault,
        ..
    };
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    begin(replay, "{\"name\":\"record_host\",\"args\":[true]}");
    let ok = prometheus_export_subject::record_host(s, "disabled.local", true);
    finish(replay, "disabled host", s, ok);

    begin(replay, "{\"name\":\"scrape\",\"args\":[63]}");
    let sok = prometheus_export_subject::scrape(s, 63);
    finish(replay, "disabled scrape", s, sok);
}

fn trace_full(bundle: i64, fault: i64) {
    var s = prometheus_export_subject::PromSubject {
        fault: fault,
        ..
    };
    let replay = start_trace(bundle, s);
    defer saul::replay_free(replay);

    begin(replay, "{\"name\":\"configure\",\"args\":[true,7,2,2,2,1]}");
    let cfg_ok = prometheus_export_subject::configure(s, true, 7, 2, 2, 2, 1);
    finish(replay, "configure", s, cfg_ok);

    // Host overflow (cap=2, insert 3)
    begin(replay, "{\"name\":\"record_host\",\"args\":[true]}");
    finish(replay, "host1", s, prometheus_export_subject::record_host(s, "a.local", true));
    begin(replay, "{\"name\":\"record_host\",\"args\":[true]}");
    finish(replay, "host2", s, prometheus_export_subject::record_host(s, "b.local", true));
    begin(replay, "{\"name\":\"record_host\",\"args\":[true]}");
    finish(replay, "host3 overflow", s, prometheus_export_subject::record_host(s, "c.local", true));

    // Route overflow (cap=2, insert 3)
    begin(replay, "{\"name\":\"record_route\",\"args\":[true]}");
    finish(replay, "route1", s, prometheus_export_subject::record_route(s, "/r1", true));
    begin(replay, "{\"name\":\"record_route\",\"args\":[true]}");
    finish(replay, "route2", s, prometheus_export_subject::record_route(s, "/r2", true));
    begin(replay, "{\"name\":\"record_route\",\"args\":[true]}");
    finish(replay, "route3 overflow", s, prometheus_export_subject::record_route(s, "/r3", true));

    // Series overflow (cap=2, insert 3)
    begin(replay, "{\"name\":\"record_series\",\"args\":[true]}");
    finish(replay, "series1", s, prometheus_export_subject::record_series(s, true));
    begin(replay, "{\"name\":\"record_series\",\"args\":[true]}");
    finish(replay, "series2", s, prometheus_export_subject::record_series(s, true));
    begin(replay, "{\"name\":\"record_series\",\"args\":[true]}");
    finish(replay, "series3 overflow", s, prometheus_export_subject::record_series(s, true));

    // Protocol attribution: H1->H3, H2->H3, H3->none
    begin(replay, "{\"name\":\"record_proto\",\"args\":[1,3]}");
    finish(replay, "h1->h3", s, prometheus_export_subject::record_proto(s, 1, 3));
    begin(replay, "{\"name\":\"record_proto\",\"args\":[2,3]}");
    finish(replay, "h2->h3", s, prometheus_export_subject::record_proto(s, 2, 3));
    begin(replay, "{\"name\":\"record_proto\",\"args\":[3,0]}");
    finish(replay, "h3->none", s, prometheus_export_subject::record_proto(s, 3, 0));

    // Cumulative histogram buckets
    begin(replay, "{\"name\":\"record_hist\",\"args\":[0]}");
    finish(replay, "hist b0", s, prometheus_export_subject::record_hist(s, 0));
    begin(replay, "{\"name\":\"record_hist\",\"args\":[1]}");
    finish(replay, "hist b1", s, prometheus_export_subject::record_hist(s, 1));
    begin(replay, "{\"name\":\"record_hist\",\"args\":[2]}");
    finish(replay, "hist b2", s, prometheus_export_subject::record_hist(s, 2));

    // Module disclosure (allowed=7, requested=63 -> clamped to 7)
    begin(replay, "{\"name\":\"scrape\",\"args\":[63]}");
    finish(replay, "scrape restricted", s, prometheus_export_subject::scrape(s, 63));

    // H3 fresh, stale, expire
    begin(replay, "{\"name\":\"publish_h3\",\"args\":[1,1,true,5]}");
    finish(replay, "h3 fresh", s, prometheus_export_subject::publish_h3(s, 1, 1, true, 5));
    begin(replay, "{\"name\":\"expire_h3\",\"args\":[]}");
    finish(replay, "h3 expire", s, prometheus_export_subject::expire_h3(s));
    begin(replay, "{\"name\":\"publish_h3\",\"args\":[1,2,false,9]}");
    finish(replay, "h3 stale", s, prometheus_export_subject::publish_h3(s, 1, 2, false, 9));
}

fn::main() {
    silly::h3_status_init_mailboxes();
    let fault = prometheus_export_subject::ACTIVE_FAULT;
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/observability/prometheus/PrometheusExport.laws.saul", laws));
    assert(read_file("proofs/observability/prometheus/PrometheusExport.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "PrometheusExport",
        laws_name: "observability/prometheus/PrometheusExport.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "observability/prometheus/PrometheusExport.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    trace_disabled(bundle, fault);
    trace_full(bundle, fault);
}
