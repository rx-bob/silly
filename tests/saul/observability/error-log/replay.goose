import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.subject;

fn begin(replay: i64, action: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, action, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn finish(replay: i64, action: u8[:], connection: silly::Connection&, attempts: i64) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, error_log_subject::snapshot(connection, attempts), reply));
    if saul::reply_status(reply, true) != 0 {
        print("error-log mismatch: ", action, " ", reply);
        assert(false);
    }
}

fn select(replay: i64, connection: silly::Connection&, global: bool, host: i64, path: i64,
    scope: i64) {
    let selected_host = if scope == 1 {
        host
    } else {
        0
    };
    let selected_path = if scope == 1 {
        path
    } else if path == 1 {
        2
    } else {
        1
    };
    let foreign = if scope == 1 {
        if path == 1 {
            2
        } else {
            1
        }
    } else {
        path
    };
    let action = str("{\"name\":\"select\",\"args\":[", global, ",", selected_host, ",", selected_path, ",", foreign, "]}");
    begin(replay, action);
    error_log_subject::select(connection, global, host, path, scope);
    finish(replay, action, connection, 0);
}

fn inert(replay: i64, connection: silly::Connection&, name: u8[:], attempts: i64) {
    let action = str("{\"name\":\"", name, "\",\"args\":[]}");
    begin(replay, action);
    // Ordered owner dispatches no reporting operation for these events.
    finish(replay, action, connection, attempts);
}

fn terminal(replay: i64, connection: silly::Connection&, reason: i64, enabled: bool, attempts: i64&) {
    let action = str("{\"name\":\"terminal\",\"args\":[", reason, ",", enabled, "]}");
    begin(replay, action);
    error_log_subject::terminal(connection, reason, enabled, attempts);
    finish(replay, action, connection, attempts);
}

fn trace(bundle: i64, global: bool, host: i64, path: i64, enabled: bool) {
    let replay = saul::replay_start(bundle, "ErrorLog");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var connection = silly::Connection {
    };
    connection.request_generation = 0;
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, error_log_subject::snapshot(connection, 0), reply));
    assert(saul::reply_status(reply, true) == 0);
    var attempts: i64 = 0;
    select(replay, connection, global, host, path, 1);
    inert(replay, connection, "retry", attempts);
    inert(replay, connection, "success", attempts);
    inert(replay, connection, "cancel", attempts);
    terminal(replay, connection, 1, enabled, attempts);
    terminal(replay, connection, 2, true, attempts);
    let reset = "{\"name\":\"reset\",\"args\":[]}";
    begin(replay, reset);
    silly::reset_connection(connection);
    attempts = 0;
    finish(replay, reset, connection, attempts);
    select(replay, connection, global, host, path, 2);
    terminal(replay, connection, 2, true, attempts);
}

fn::main() {
    qlimit<error_log_subject::Formatted>(8);
    qlimit<error_log_subject::Enqueued>(8);
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/observability/error-log/ErrorLog.laws.saul", laws));
    assert(read_file("proofs/observability/error-log/ErrorLog.proof.saul", proof));
    let config = saul::Configuration {
        machine: "ErrorLog",
        laws_name: "observability/error-log/ErrorLog.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "observability/error-log/ErrorLog.proof.saul",
        proof: proof,
    };
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    for global in 2 {
        for host in 3 {
            for path in 3 {
                for enabled in 2 {
                    trace(bundle, global == 1, host, path, enabled == 1);
                }
            }
        }
    }
    print("error-log production replay passed (36 traces)");
}
