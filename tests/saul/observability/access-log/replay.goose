import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.subject;

fn action(replay: i64, name: u8[:], connection: silly::Connection&, scope: i64, ordered: i64, accepted: i64) {
    var reply: u8[>..] = [];
    let snapshot = access_log_subject::snapshot(connection, scope, ordered, accepted);
    assert(saul::replay_finish_action(replay, snapshot, reply));
    if saul::reply_status(reply, true) != 0 {
        print("access-log mismatch: ", name, " ", reply);
        assert(false);
    }
}

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn trace(bundle: i64, plan: silly::RoutePlan<access_log_subject::Route>&, scope: i64,
    accepts: bool, delivered: bool, payload: i64) {
    let replay = saul::replay_start(bundle, "AccessLog");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var connection = silly::Connection {
    };
    var ordered: i64 = 0;
    var accepted: i64 = 0;
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, access_log_subject::snapshot(connection, 0, ordered, accepted), reply));
    assert(saul::reply_status(reply, true) == 0);
    let finish_input = str("{\"name\":\"finish\",\"args\":[", delivered, ",", accepts, "]}");
    begin(replay, finish_input);
    access_log_subject::finish(connection, plan, delivered, accepts, ordered, accepted);
    action(replay, "idle finish", connection, 0, ordered, accepted);
    for generation in 2 {
        let selected = if generation == 0 {
            scope
        } else {
            (scope + 1) % 3
        };
        begin(replay, str("{\"name\":\"start\",\"args\":[", selected, "]}"));
        access_log_subject::select(connection, plan, selected);
        action(replay, "start", connection, selected, ordered, accepted);
        begin(replay, str("{\"name\":\"write\",\"args\":[", payload, ",2]}"));
        access_log_subject::project_write(connection, payload, 2);
        action(replay, "write payload", connection, selected, ordered, accepted);
        begin(replay, "{\"name\":\"write\",\"args\":[0,0]}");
        access_log_subject::project_write(connection, 0, 0);
        action(replay, "retry", connection, selected, ordered, accepted);
        for reason in 1..3 {
            begin(replay, str("{\"name\":\"reason\",\"args\":[", reason, "]}"));
            silly::report_request_failure(connection, silly::DISABLED_LOGGER,
                if reason == 1 {
                    "body_truncated"
                } else {
                    "write_error"
                }, false, 400);
            action(replay, "reason", connection, selected, ordered, accepted);
        }
        for repeat in 2 {
            begin(replay, finish_input);
            access_log_subject::finish(connection, plan, delivered, accepts, ordered, accepted);
            action(replay, "finish", connection, selected, ordered, accepted);
        }
        begin(replay, "{\"name\":\"reset\",\"args\":[]}");
        silly::reset_connection(connection);
        ordered = 0;
        accepted = 0;
        action(replay, "reset", connection, 0, ordered, accepted);
    }
}

fn::main() {
    qlimit<access_log_subject::Attempt>(8);
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/observability/access-log/AccessLog.laws.saul", laws));
    assert(read_file("proofs/observability/access-log/AccessLog.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "AccessLog",
        laws_name: "observability/access-log/AccessLog.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "observability/access-log/AccessLog.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    var entries: silly::RouteEntry<access_log_subject::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<access_log_subject::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    access_log_subject::register(router, "repeat");
    access_log_subject::register(router, "repeat");
    router.host("home.example") {
        r =>
        r.alias("home.example");
        access_log_subject::register(r, "home");
        r.scope("/a") {
            a =>
            access_log_subject::register(a, "path");
            a.get("/page", access_log_subject::Route.Home);
        };
        r.get("/other", access_log_subject::Route.Home);
    };
    router.host("foreign.example") {
        r =>
        r.alias("foreign.example");
        access_log_subject::register(r, "foreign");
        r.get("/", access_log_subject::Route.Home);
    };
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    for scope in 3 {
        for accept in 2 {
            for delivered in 2 {
                for payload in 3 {
                    trace(bundle, plan, scope, accept == 1, delivered == 1, payload);
                }
            }
        }
    }
    print("access-log production replay passed (36 traces)");
}
