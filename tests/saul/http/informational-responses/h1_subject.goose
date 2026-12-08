namespace informational_subject;

import silly from "../../../..";

import std;

import.subject_common;

fn h1_projection(connection: silly::Connection&, completed: i64, outcome: Outcome) -> Projection {
    return Projection {
        generation: connection.request_generation as i64,
        target: connection.informational,
        completed: completed,
        final_selected: connection.completion.status,
        final_committed: connection.response_started,
        committed_status: if connection.response_started {
            connection.completion.status
        } else {
            0
        },
        cancelled: outcome.cancelled,
        terminal: outcome.count > 0,
    };
}

fn count_heads(bytes: u8[:]) -> i64 {
    var count = 0;
    var at = 0;
    while at < bytes.len {
        let end = find(bytes[at..], "\r\n\r\n");
        if end < 0 {
            break;
        }
        count += 1;
        at += end + 4;
    }
    return count;
}

fn h1_trace(output: u8[>..]&, cancel: bool, enabled: bool) {
    row(output, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    var bytes: u8[512] = [0; 512];
    var connection = silly::Connection {
        socket: pair.writer,
        generation: 1,
        request_generation: 1,
        phase: silly::ConnectionPhase.Reading,
        completion_pending: true,
        informational_bytes: bytes,
        informational: silly::InformationalOutput {
            cap: 512,
            policy: if enabled {
                silly::SendInformational.All
            } else {
                silly::SendInformational.ExceptH1
            },
            minor: 1,
            ..
        },
        ..
    };
    let request = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    silly::check_informational_eligibility(connection.informational, request);
    var outcome = Outcome {
    };
    start(output, h1_projection(connection, 0, outcome), 1, if enabled {
            1
        } else {
            0
        }, 0);
    h1_offers(output, connection, bytes, outcome, enabled);
    var hooks = silly::HookState {
    };
    var head: u8[512] = [0; 512];
    var body: u8[2] = [0; 2];
    var empty: u8[0] = [];
    let buffers = silly::ConnectionBuffers {
        input: empty,
        head: head,
        body: body,
        request: empty,
        staging: empty,
        hooks: hooks,
        ..
    };
    stage_h1(connection, buffers);
    selected(output, h1_projection(connection, 0, outcome));
    var state = H1Drive {
        connection: connection,
        buffers: buffers,
        reader: pair.reader,
        outcome: outcome,
    };
    h1_drive(output, state, enabled, cancel);
}

fn stage_h1(connection: silly::Connection&, buffers: silly::ConnectionBuffers) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var payload: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: storage,
        output: payload,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::stage_reply(connection, buffers, response, silly::ResponseWireOptions {
        }, buffers.head.len) == silly::ResponseError.None);
}

struct H1Drive {
    connection: silly::Connection&,
    buffers: silly::ConnectionBuffers,
    reader: silly_transport::Descriptor,
    outcome: Outcome,
}

fn h1_offers(output: u8[>..]&, connection: silly::Connection&, bytes: u8[:], outcome: Outcome, enabled: bool) {
    {
        var target = silly::InformationalOffer {
            state: connection.informational,
            bytes: bytes
        };
        let got = silly::publish_informational(target, 103, HINTS, 128);
        let wanted = if enabled {
            silly::InformationalResult.Accepted
        } else {
            silly::InformationalResult.Suppressed
        };
        assert(got == wanted);
    }
    offer(output, h1_projection(connection, 0, outcome), 1, 103, 1, FIRST_H1.len);
    if enabled {
        {
            var target = silly::InformationalOffer {
                state: connection.informational,
                bytes: bytes
            };
            assert(silly::publish_informational(target, 100, EMPTY, 128) == silly::InformationalResult.Invalid);
            assert(silly::publish_informational(target, 103, EMPTY, 128) == silly::InformationalResult.Suppressed);
        }
        offer(output, h1_projection(connection, 0, outcome), 1, 103, 0, FIRST_H1.len);
        {
            var target = silly::InformationalOffer {
                state: connection.informational,
                bytes: bytes
            };
            assert(silly::publish_informational(target, 102, EMPTY, 128) == silly::InformationalResult.Accepted);
        }
        offer(output, h1_projection(connection, 0, outcome), 1, 102, 0, SECOND_H1.len);
    }
}

fn h1_write(state: H1Drive&, budget: i64) {
    var driver = silly::NoState {
    };
    fn observer(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observed(state.outcome, event);
    }
    silly::write_connection_observed(state.connection, state.buffers.head, state.buffers.body, budget,
        driver, state.buffers.hooks, observer);
}

fn h1_cancel(state: H1Drive&) {
    var driver = silly::NoState {
    };
    fn observer(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observed(state.outcome, event);
    }
    silly::finish_transfer(state.connection, driver, state.buffers.hooks, silly::TransferOutcome.Cancelled,
        observer);
}

fn h1_drive_projection(state: H1Drive&, completed: i64) -> Projection {
    return h1_projection(state.connection, completed, state.outcome);
}

fn h1_drive(output: u8[>..]&, state: H1Drive&, enabled: bool, cancel: bool) {
    var wire: u8[>..] = [];
    if enabled {
        h1_write(state, 4);
        capture(state.reader, wire, 4);
        assert(wire == FIRST_H1[..4]);
        assert(state.connection.completion.wire_bytes == 4);
        assert(state.connection.head_sent == 0);
        assert(!state.connection.response_started);
        assert(state.outcome.count == 0);
        progress(output, "h1-interim-partial", h1_drive_projection(state, count_heads(wire)), 4);
        h1_write(state, 0);
        empty_socket(state.reader);
        assert(state.connection.completion.wire_bytes == wire.len);
        progress(output, "h1-retry", h1_drive_projection(state, count_heads(wire)), 0);
        if cancel {
            h1_cancel(state);
            assert(state.outcome.count == 1);
            assert(state.outcome.cancelled);
            generation_action(output, "h1-cancel", h1_drive_projection(state, count_heads(wire)), "cancel");
            silly::release_connection(state.connection);
            return;
        }
        h1_write(state, FIRST_H1.len - 4);
        capture(state.reader, wire, FIRST_H1.len - 4);
        assert(wire == FIRST_H1);
        assert(state.connection.head_sent == 0);
        assert(!state.connection.response_started);
        progress(output, "h1-first-complete", h1_drive_projection(state, count_heads(wire)), FIRST_H1.len - 4);
        h1_write(state, SECOND_H1.len);
        capture(state.reader, wire, SECOND_H1.len);
        assert(wire == str(FIRST_H1, SECOND_H1));
        assert(!state.connection.response_started);
        assert(state.connection.head_sent == 0);
        assert(state.outcome.count == 0);
        progress(output, "h1-second-complete", h1_drive_projection(state, count_heads(wire)), SECOND_H1.len);
    }
    h1_final(output, state, wire);
}

fn h1_final(output: u8[>..]&, state: H1Drive&, wire: u8[>..]&) {
    let interim = wire.len;
    let completed = count_heads(wire);
    h1_write(state, 1);
    capture(state.reader, wire, 1);
    assert(wire[interim] == 'H');
    assert(state.connection.response_started);
    assert(state.connection.completion.status == 200);
    assert(state.connection.completion.wire_bytes == wire.len);
    progress(output, "h1-final-positive", h1_drive_projection(state, completed), 1, true);
    let remaining = state.connection.head_bytes - state.connection.head_sent + state.connection.body_bytes;
    h1_write(state, remaining);
    capture(state.reader, wire, remaining);
    assert(starts_with(wire[interim..], "HTTP/1.1 200 OK\r\n"));
    assert(wire[wire.len - 2..] == "ok");
    assert(state.outcome.count == 1);
    assert(!state.outcome.cancelled);
    generation_action(output, "h1-delivered", h1_drive_projection(state, completed), "complete");
}
