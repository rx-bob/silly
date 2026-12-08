import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.lease;
import.subject;

fn begin(replay: i64, input: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, input, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn verify(replay: i64, name: u8[:], source: silly::StatusSource&, connection: silly::Connection&, observed: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, status_subject::snapshot(source, connection, observed), reply));
    if saul::reply_status(reply, true) != 0 {
        print("status-snapshot mismatch: ", name, " ", reply);
        assert(false);
    }
}

fn::main() {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("laws/observability/status/StatusSnapshot.laws.saul", laws));
    assert(read_file("proofs/observability/status/StatusSnapshot.proof.saul", proof));
    var reply: u8[>..] = [];
    let config = saul::Configuration {
        machine: "StatusSnapshot",
        laws_name: "observability/status/StatusSnapshot.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "observability/status/StatusSnapshot.proof.saul",
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    let replay = saul::replay_start(bundle, "StatusSnapshot");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var timings: silly::StatusTiming[1] = [silly::StatusTiming {
        }];
    var source = silly::StatusSource {
        modules: silly::STATUS_ALL,
        duration_stats: true,
        expected: 2,
        epoch: 1,
        now: 1000,
        h1_timing: timings,
        ..
    };
    var hooks = silly::HookState {
        status_source: source,
        ..
    };
    var connection = silly::Connection {
    };
    silly::initialize_status_mailboxes(2);
    defer silly::reclaim_status_mailboxes(2);
    status_subject::sample(source, hooks, 0);
    var observed = status_subject::view(source, true, true);
    reply.clear();
    assert(saul::replay_begin_init(replay, "[]", reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, status_subject::snapshot(source, connection, observed), reply));
    assert(saul::reply_status(reply, true) == 0);
    exercise_requests(replay, source, hooks, connection, observed);
    exercise_views(replay, source, hooks, connection, observed);
    var lease = config;
    lease.machine = "StatusLease";
    status_lease::run(lease, false);
    status_lease::run(lease, true);
    print("status-snapshot production replay passed: 27 snapshot transitions and 14 lease transitions");
    status_subject::h2_trace();
}

fn exercise_requests(replay: i64, source: silly::StatusSource&, hooks: silly::HookState&,
    connection: silly::Connection&, observed: u8[:]) {
    let epochs: i64[6] = [1, 1, 1, 2, 1, 1];
    let seqs: i64[6] = [2, 2, 1, 9, 3, 4];
    for index in epochs.len {
        begin(replay, str("{\"name\":\"publish\",\"args\":[", epochs[index], ",", seqs[index], "]}"));
        status_subject::publish(source, epochs[index], seqs[index]);
        verify(replay, "publish", source, connection, observed);
    }
    for n in 3 {
        begin(replay, "{\"name\":\"start\",\"args\":[]}");
        status_subject::start(source, connection);
        verify(replay, "start", source, connection, observed);
        if n == 2 {
            begin(replay, "{\"name\":\"stale_timing\",\"args\":[]}");
            silly::status_timing_finish(source, connection.slot, false, connection.generation,
                connection.request_generation - 1, silly::TransferOutcome.Delivered);
            status_subject::sample(source, hooks, source.frames[0].total_rows);
            verify(replay, "stale_timing", source, connection, observed);
        }
        for _ in 2 {
            let delivered = n != 1;
            begin(replay, str("{\"name\":\"finish\",\"args\":[", delivered, "]}"));
            status_subject::finish(hooks, connection, delivered);
            verify(replay, "finish", source, connection, observed);
        }
    }
    for rows in[0, 1, 32, 33] {
        begin(replay, str("{\"name\":\"sample\",\"args\":[", rows, "]}"));
        status_subject::sample(source, hooks, rows);
        verify(replay, "sample", source, connection, observed);
    }
}

fn exercise_views(replay: i64, source: silly::StatusSource&, hooks: silly::HookState&,
    connection: silly::Connection&, initial: u8[..512]) {
    var observed = initial;
    for step in 5 {
        if step == 2 {
            begin(replay, "{\"name\":\"expire\",\"args\":[]}");
            source.now += 1001;
            status_subject::sample(source, hooks, source.frames[0].total_rows);
            verify(replay, "expire", source, connection, observed);
        }
        if step == 3 {
            begin(replay, "{\"name\":\"publish\",\"args\":[1,5]}");
            status_subject::publish(source, 1, 5);
            verify(replay, "publish", source, connection, observed);
        }
        let main = step != 1 && step != 4;
        let allow_events = step < 3;
        begin(replay, str("{\"name\":\"view\",\"args\":[", main, ",", allow_events, "]}"));
        observed = status_subject::view(source, main, allow_events);
        verify(replay, "view", source, connection, observed);
    }
    var out: u8[>..] = [];
    assert(silly::status_json(source, silly::STATUS_ALL, out, 65536));
    assert(!includes(out, "PRIVATE_TARGET_TOKEN"));
    assert(!includes(out, "PRIVATE_AUDIT_TOKEN"));

}

fn includes(bytes: u8[:], token: u8[:]) -> bool {
    if token.len > bytes.len {
        return false;
    }
    for index in bytes.len - token.len + 1 {
        if bytes[index..index + token.len] == token {
            return true;
        }
    }
    return false;
}
