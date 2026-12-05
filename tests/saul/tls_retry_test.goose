import quill from "../../vendors/quill";
import saul from "../../../saul.goose";
import silly from "../../";

import os;
import std;

extern fn tls_retry_fixture_provider() -> i64;

extern fn tls_retry_fixture_trace() -> i64;

extern fn tls_retry_fixture_result(result: i64);

extern fn tls_retry_fixture_length() -> i64;

extern fn tls_retry_fixture_byte(index: i64) -> i64;

extern fn tls_retry_fixture_calls() -> i64;

extern fn tls_retry_fixture_reads() -> i64;

fn replay_snapshot(connection: silly::Connection&, cursor: silly::WireCursor&, initial: bool) -> u8[>..] {
    let position = cursor.prefix_sent + cursor.payload_sent + cursor.suffix_sent;
    let phase = if connection.phase == silly::ConnectionPhase.Free {
        3
    } else if connection.tls_operation == 2 {
        if connection.tls_want != 0 && !connection.tls_ready {
            2
        } else {
            1
        }
    } else {
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"identity\":", if initial {
            0
        } else {
            connection.tls_write_identity
        },
        ",\"start\":", if initial {
            position
        } else {
            connection.tls_write_start
        },
        ",\"length\":", if initial {
            0
        } else {
            connection.tls_write_frozen_len
        },
        ",\"cursor\":", position, ",\"phase\":", phase, ",\"direction\":",
        if phase == 2 {
            connection.tls_want
        } else {
            0
        }, ",\"ended\":", phase == 3, "}}");
}

fn replay_action(replay: i64, action: const u8[:], connection: silly::Connection&, cursor: silly::WireCursor&) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, replay_snapshot(connection, cursor, false), reply));
    if saul::reply_status(reply, true) != 0 {
        print(action, reply);
        assert(false);
    }
}

fn replay_begin(replay: i64, action: const u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, action, reply));
    if saul::reply_status(reply, false) != 0 {
        print(action, reply);
        assert(false);
    }
}

fn replay_trace(bundle: i64, machine: const u8[:], offset: i64, count: i64, order: i64, fail: bool) {
    print("replay offset=", offset, " count=", count, " order=", order, " failure=", fail);
    let binary = "a\x00\xffz";
    let parts = silly::WireParts {
        payload: binary,
        ..
    };
    var connection = silly::Connection {
        tls_provider: tls_retry_fixture_provider(),
        tls_session: 1,
        generation: 1,
        phase: silly::ConnectionPhase.Writing,
        ..
    };
    var cursor = silly::WireCursor {
        payload_sent: offset,
        ..
    };
    let replay = saul::replay_start(bundle, machine);
    assert(replay != 0);
    defer saul::replay_free(replay);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, str("[", offset, "]"), reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, replay_snapshot(connection, cursor, true), reply));
    if saul::reply_status(reply, true) != 0 {
        print(reply);
        assert(false);
    }
    assert(silly::prepare_tls_write(connection, cursor, parts, 4));
    let begin = str("{\"name\":\"begin_offer\",\"args\":[", connection.tls_write_identity,
        ",", connection.tls_write_len, "]}");
    replay_begin(replay, begin);
    replay_action(replay, begin, connection, cursor);
    replay_waits(replay, connection, cursor, parts, offset, order);
    replay_finish(replay, connection, cursor, parts, count, fail);
}

fn replay_waits(replay: i64, connection: silly::Connection&, cursor: silly::WireCursor&,
    parts: silly::WireParts, offset: i64, order: i64) {
    let binary = "a\x00\xffz";
    for turn in 0..3 {
        let direction = if (turn + order) % 2 == 0 {
            1
        } else {
            2
        };
        let want = str("{\"name\":\"want\",\"args\":[", direction, "]}");
        replay_begin(replay, want);
        tls_retry_fixture_result(-direction);
        let result = silly::write_tls_wire(connection, cursor, parts, 1);
        assert(result.status == silly::WireStatus.Blocked);
        assert(tls_retry_fixture_length() == 4 - offset);
        for i in 0..(4 - offset) {
            assert(tls_retry_fixture_byte(i) == binary[offset + i]);
        }
        replay_action(replay, want, connection, cursor);
        let unrelated = if direction == 1 {
            2
        } else {
            1
        };
        let unrelated_action = str("{\"name\":\"ready\",\"args\":[", unrelated, "]}");
        replay_begin(replay, unrelated_action);
        silly::tls_observe_ready(connection, 1, unrelated as i32);
        replay_action(replay, unrelated_action, connection, cursor);
        let ready = str("{\"name\":\"ready\",\"args\":[", direction, "]}");
        replay_begin(replay, ready);
        silly::tls_observe_ready(connection, 1, direction as i32);
        replay_action(replay, ready, connection, cursor);
        replay_begin(replay, ready);
        silly::tls_observe_ready(connection, 1, direction as i32);
        replay_action(replay, ready, connection, cursor);
    }
}

fn replay_finish(replay: i64, connection: silly::Connection&, cursor: silly::WireCursor&,
    parts: silly::WireParts, count: i64, fail: bool) {
    if fail {
        let failure = "{\"name\":\"fail\",\"args\":[]}";
        replay_begin(replay, failure);
        tls_retry_fixture_result(-4);
        assert(silly::write_tls_wire(connection, cursor, parts, 1).status == silly::WireStatus.Failed);
        silly::release_connection(connection);
        replay_action(replay, failure, connection, cursor);
        let late_failure = "{\"name\":\"ready\",\"args\":[1]}";
        replay_begin(replay, late_failure);
        silly::tls_observe_ready(connection, 1, silly_transport::READ);
        replay_action(replay, late_failure, connection, cursor);
        return;
    }
    let success = str("{\"name\":\"success\",\"args\":[", count, "]}");
    replay_begin(replay, success);
    tls_retry_fixture_result(count);
    assert(silly::write_tls_wire(connection, cursor, parts, 1).count == count);
    replay_action(replay, success, connection, cursor);
    let cancel = "{\"name\":\"cancel\",\"args\":[]}";
    replay_begin(replay, cancel);
    silly::release_connection(connection);
    replay_action(replay, cancel, connection, cursor);
    let late = "{\"name\":\"ready\",\"args\":[1]}";
    replay_begin(replay, late);
    silly::tls_observe_ready(connection, 1, silly_transport::READ);
    replay_action(replay, late, connection, cursor);
    connection.phase = silly::ConnectionPhase.Writing;
    connection.poll_generation = 1;
    connection.generation = 2;
    assert(silly::owner_ready_event(connection, silly_transport::READ) == 0);
    connection.poll_generation = 2;
    assert(silly::owner_ready_event(connection, silly_transport::READ) == silly_transport::READ);
    connection.tls_ready = false;
    connection.tls_want = silly_transport::READ;
    silly::tls_observe_ready(connection, 1, silly_transport::READ);
    assert(!connection.tls_ready);
}

fn unused_handler(driver: silly::NoState&, ctx: silly::Context<silly::NoState, silly::NoStream> & ) {
}

fn owner_dispatch_test() {
    var connection = silly::Connection {
        tls_provider: tls_retry_fixture_provider(),
        tls_session: 1,
        generation: 1,
        poll_generation: 1,
        phase: silly::ConnectionPhase.Writing,
        close_after_reply: false,
        head_bytes: 4,
        ..
    };
    var connections: silly::Connection[1] = [connection];
    var input: u8[128] = [0; 128];
    var head: u8[128] = [0; 128];
    head[0] = 'a';
    head[1] = 'b';
    head[2] = 'c';
    head[3] = 'd';
    var body: u8[128] = [0; 128];
    var request: u8[128] = [0; 128];
    var staging: u8[128] = [0; 128];
    var fds: i32[3] = [-1; 3];
    var interests: i32[3] = [0; 3];
    var events: i32[3] = [0; 3];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: connections,
        input: input,
        head: head,
        body: body,
        request: request,
        staging: staging,
        fds: fds,
        interests: interests,
        events: events,
        hooks: hooks,
        ..
    };
    let options = silly::ServerOptions {
        limits: silly::Limits {
            head_bytes_max: 128,
            body_bytes_max: 128,
            output_bytes_max: 128,
            ..
        },
        connections_max: 1,
        response_head_bytes_max: 128,
        work_bytes_per_turn: 4,
        ..
    };
    owner_dispatch_exercise(storage, options);
}

fn owner_dispatch_exercise(storage: silly::ServerStorage&, options: silly::ServerOptions) {
    var driver = silly::NoState {
    };
    var cursor = silly::WireCursor {
    };
    let parts = silly::WireParts {
        prefix: storage.head[..4],
        ..
    };
    tls_retry_fixture_result(-1);
    assert(silly::write_tls_wire(storage.connections[0], cursor, parts, 4).status == silly::WireStatus.Blocked);
    silly::prepare_poll(storage, silly_transport::Descriptor {
        }, silly_transport::Descriptor {
        });
    assert(storage.interests[2] == silly_transport::READ);
    let before = tls_retry_fixture_calls();
    storage.events[2] = silly_transport::WRITE;
    silly::service_connections(storage, options, 0, driver, unused_handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_retry_fixture_calls() == before);
    storage.events[2] = silly_transport::READ;
    tls_retry_fixture_result(1);
    silly::service_connections(storage, options, 0, driver, unused_handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_retry_fixture_calls() == before + 1);
    assert(storage.connections[0].head_sent == 1);
    storage.connections[0].tls_operation = 1;
    storage.connections[0].tls_want = silly_transport::WRITE;
    storage.events[2] = silly_transport::WRITE;
    silly::prepare_poll(storage, silly_transport::Descriptor {
        }, silly_transport::Descriptor {
        });
    let reads = tls_retry_fixture_reads();
    tls_retry_fixture_result(-1);
    silly::service_connections(storage, options, 0, driver, unused_handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_retry_fixture_reads() == reads + 1);
    assert(tls_retry_fixture_calls() == before + 1);
    storage.connections[0].poll_generation = 1;
    storage.connections[0].generation = 2;
    storage.events[2] = silly_transport::WRITE;
    silly::service_connections(storage, options, 0, driver, unused_handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_retry_fixture_reads() == reads + 1);
    assert(tls_retry_fixture_calls() == before + 1);
    storage.connections[0].poll_generation = 2;
    storage.connections[0].tls_operation = 2;
    storage.connections[0].tls_want = silly_transport::READ;
    storage.events[2] = silly_transport::CLOSED;
    silly::service_connections(storage, options, 0, driver, unused_handler,
        silly::default_response_error, silly::no_server_observer);
    assert(storage.connections[0].phase == silly::ConnectionPhase.Free);
    assert(storage.connections[0].tls_session == 0);
    assert(tls_retry_fixture_calls() == before + 1);
}

fn check_direct_write(offset: i64, count: i64) {
    let binary = "a\x00\xffz";
    var connection = silly::Connection {
        tls_provider: tls_retry_fixture_provider(),
        tls_session: 1,
        generation: 1,
        phase: silly::ConnectionPhase.Writing,
        ..
    };
    var cursor = silly::WireCursor {
        payload_sent: offset,
        ..
    };
    let parts = silly::WireParts {
        payload: binary,
        ..
    };
    tls_retry_fixture_result(-1);
    let first = silly::write_tls_wire(connection, cursor, parts, 4);
    assert(first.status == silly::WireStatus.Blocked);
    assert(connection.tls_operation == 2);
    assert(connection.tls_want == silly_transport::READ);
    assert(cursor.payload_sent == offset);
    assert(tls_retry_fixture_length() == 4 - offset);
    for i in 0..(4 - offset) {
        assert(tls_retry_fixture_byte(i) == binary[offset + i]);
    }
    let calls = tls_retry_fixture_calls();
    silly::tls_observe_ready(connection, 1, silly_transport::WRITE);
    assert(silly::write_tls_wire(connection, cursor, parts, 1).status == silly::WireStatus.Blocked);
    assert(tls_retry_fixture_calls() == calls);
    silly::tls_observe_ready(connection, 1, silly_transport::READ);
    tls_retry_fixture_result(-2);
    let second = silly::write_tls_wire(connection, cursor, parts, 1);
    assert(second.status == silly::WireStatus.Blocked);
    assert(connection.tls_operation == 2);
    assert(connection.tls_want == silly_transport::WRITE);
    assert(cursor.payload_sent == offset);
    assert(tls_retry_fixture_length() == 4 - offset);
    for i in 0..(4 - offset) {
        assert(tls_retry_fixture_byte(i) == binary[offset + i]);
    }
    silly::tls_observe_ready(connection, 1, silly_transport::WRITE);
    tls_retry_fixture_result(count);
    let third = silly::write_tls_wire(connection, cursor, parts, 1);
    assert(third.count == count);
    assert(cursor.payload_sent == offset + count);
    assert(connection.tls_operation == 0);
    assert(connection.tls_want == 0);
}

fn check_overcount() {
    let binary = "a\x00\xffz";
    var connection = silly::Connection {
        tls_provider: tls_retry_fixture_provider(),
        tls_session: 1,
        ..
    };
    var cursor = silly::WireCursor {
        ..
    };
    let parts = silly::WireParts {
        payload: binary,
        ..
    };
    tls_retry_fixture_result(5);
    assert(silly::write_tls_wire(connection, cursor, parts, 4).status == silly::WireStatus.InvalidState);
    let calls = tls_retry_fixture_calls();
    tls_retry_fixture_result(1);
    assert(silly::write_tls_wire(connection, cursor, parts, 4).status == silly::WireStatus.InvalidState);
    assert(tls_retry_fixture_calls() == calls);
    assert(cursor.payload_sent == 0);
}

fn::main() {
    owner_dispatch_test();
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("tests/saul/TlsRetry.laws.saul", laws));
    assert(read_file("tests/saul/TlsRetry.proof.saul", proof));
    var config = saul::Configuration {
        machine: "TlsRetry",
        laws_name: "TlsRetry.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "TlsRetry.proof.saul",
        proof: proof
    };
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print(reply);
        assert(false);
    }
    defer saul::bundle_free(bundle);
    let binary = "a\x00\xffz";
    let selected = tls_retry_fixture_trace();
    assert(selected >= - 1);
    var trace_id: i64 = 0;
    for offset in 0..3 {
        for count in 1..(4 - offset + 1) {
            for order in 0..2 {
                if selected == -1 || selected == trace_id {
                    print("trace id=", trace_id);
                    replay_trace(bundle, config.machine, offset, count, order, false);
                }
                trace_id += 1;
            }
            check_direct_write(offset, count);
        }
        for order in 0..2 {
            if selected == -1 || selected == trace_id {
                print("trace id=", trace_id);
                replay_trace(bundle, config.machine, offset, 1, order, true);
            }
            trace_id += 1;
        }
    }
    check_overcount();
    print("tls retry replay passed; selected trace: ", selected);
}
