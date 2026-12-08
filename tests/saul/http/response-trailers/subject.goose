namespace response_trailer_subject;

import silly from "../../../..";

import std;

struct Projection {
    generation: i64 = 0,
    eligible: bool = false,
    body: i64 = 0,
    terminal: i64 = 0,
    acknowledged: i64 = 0,
    delivered: bool = false,
    cancelled: bool = false,
}

struct Outcome {
    delivered: bool = false,
    cancelled: bool = false,
    count: i64 = 0,
}

fn observe(outcome: Outcome&, event: silly::ServerEvent) -> silly::HookResult {
    match event {
        TransferFinished finished => {
            outcome.count += 1;
            outcome.delivered = finished.completion.transfer == silly::TransferOutcome.Delivered;
            outcome.cancelled = finished.completion.transfer == silly::TransferOutcome.Cancelled;
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

fn row(output: u8[>..]&, label: u8[:], action: u8[:], p: Projection) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"generation\":", p.generation,
        ",\"eligible\":", p.eligible, ",\"body\":", p.body, ",\"terminal\":", p.terminal,
        ",\"acknowledged\":", p.acknowledged, ",\"delivered\":", p.delivered,
        ",\"cancelled\":", p.cancelled, "}}\n");
}

fn start(output: u8[>..]&, p: Projection) {
    row(output, "start", str("{\"name\":\"start\",\"args\":[", p.generation, ",", p.eligible,
        ",", p.body, ",", p.terminal, "]}"), p);
}

fn progress(output: u8[>..]&, label: u8[:], p: Projection, amount: i64, payload: bool) {
    row(output, label, str("{\"name\":\"", if payload {
            "payload"
        } else {
            "advance"
        },
        "\",\"args\":[", p.generation, ",", amount, "]}"), p);
}

fn capture(socket: silly_transport::Descriptor, expected: u8[:]) {
    var bytes: u8[256] = [0; 256];
    var offset: i64 = 0;
    while offset < expected.len {
        let result = silly_transport::read(socket, bytes[..min(bytes.len, expected.len - offset)]);
        assert(result.status == silly_transport::IoStatus.Ready);
        assert(result.count > 0);
        assert(bytes[..result.count] == expected[offset..offset + result.count]);
        offset += result.count;
    }
}

fn h1_trace(output: u8[>..]&, cancel: bool = false) {
    row(output, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    var connection = silly::Connection {
        socket: pair.writer,
        generation: 1,
        request_generation: 1,
        completion_pending: true,
        ..
    };
    var hooks = silly::HookState {
    };
    var head: u8[512] = [0; 512];
    var body: u8[2] = [0; 2];
    var bytes: u8[0] = [];
    let buffers = silly::ConnectionBuffers {
        input: bytes,
        head: head,
        body: body,
        request: bytes,
        staging: bytes,
        hooks: hooks,
    };
    stage_h1(connection, buffers, silly::ResponseWireOptions {
        }, true);
    drive_h1(output, connection, buffers, pair.reader, cancel);
}

fn stage_h1(connection: silly::Connection&, buffers: silly::ConnectionBuffers,
    options: silly::ResponseWireOptions, include_trailer: bool) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var payload: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
            output_bytes_max: 2,
            ..
        },
        header_fields: fields,
        header_bytes: storage,
        output: payload,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    if include_trailer {
        assert(silly::add_trailer(response, "X-Job-Result", "ready") == silly::ResponseError.None);
    }
    assert(silly::stage_reply(connection, buffers, response, options, buffers.head.len) == silly::ResponseError.None);
}

fn drive_h1(output: u8[>..]&, connection: silly::Connection&, buffers: silly::ConnectionBuffers,
    reader: silly_transport::Descriptor, cancel: bool) {
    let head = buffers.head;
    let body = buffers.body;
    let hooks .= buffers.hooks;
    let head_bytes = connection.head_bytes;
    let terminal = connection.terminal_bytes;
    assert(head[head_bytes..head_bytes + terminal] == "\r\n0\r\nX-Job-Result: ready\r\n\r\n");
    var outcome = Outcome {
    };
    var driver = silly::NoState {
    };
    fn observed(state: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observe(outcome, event);
    }
    var p = Projection {
        generation: 1,
        eligible: true,
        body: connection.body_bytes,
        terminal: terminal
    };
    start(output, p);
    silly::write_connection_observed(connection, head, body, head_bytes, driver, hooks, observed);
    capture(reader, head[..head_bytes]);
    assert(outcome.count == 0);
    silly::write_connection_observed(connection, head, body, 2, driver, hooks, observed);
    capture(reader, "ok");
    p.body = connection.body_bytes - connection.body_sent;
    progress(output, "h1-payload", p, 2, true);
    silly::write_connection_observed(connection, head, body, terminal - 1, driver, hooks, observed);
    capture(reader, head[head_bytes..head_bytes + terminal - 1]);
    p.acknowledged = connection.terminal_sent;
    p.delivered = outcome.delivered;
    progress(output, "h1-partial", p, terminal - 1, false);
    silly::write_connection_observed(connection, head, body, 0, driver, hooks, observed);
    assert(connection.terminal_sent == p.acknowledged);
    assert(outcome.count == 0);
    progress(output, "h1-retry", p, 0, false);
    if cancel {
        silly::finish_transfer(connection, driver, hooks, silly::TransferOutcome.Cancelled, observed);
        p.cancelled = outcome.cancelled;
        assert(outcome.count == 1);
        assert(!outcome.delivered);
        row(output, "h1-cancel", "{\"name\":\"cancel\",\"args\":[1]}", p);
        silly::release_connection(connection);
        return;
    }
    silly::write_connection_observed(connection, head, body, 1, driver, hooks, observed);
    capture(reader, head[head_bytes + terminal - 1..head_bytes + terminal]);
    p.acknowledged += 1;
    p.delivered = outcome.delivered;
    assert(outcome.count == 1);
    progress(output, "h1-final-crlf", p, 1, false);
    silly::release_connection(connection);
}

fn h2_trace(output: u8[>..]&, reject_peer: bool = false) {
    row(output, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    defer silly_transport::close(pair.writer);
    var hooks = silly::HookState {
    };
    var connection = silly::Connection {
        socket: pair.writer,
        generation: 1,
        ..
    };
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
            generation: 1,
            ..
        }];
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {
        }];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {
        }];
    var request_bytes: u8[2] = [0; 2];
    var response_bytes: u8[2] = [0; 2];
    var streams = silly::H2StreamOwner {
    };
    silly::h2_stream_owner_init(streams, slots);
    var owner = silly::H2OwnerStorage {
        connections: sessions,
        requests: requests,
        request_payload: request_bytes,
        response_payload: response_bytes,
        streams: copy(streams),
        ..
    };
    let session .= owner.connections[0];
    session.settings.max_frame_size = 8;
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    assert(key.slot == 0);
    owner.requests[0].head_valid = true;
    silly::h2_track_open(session, key);
    assert(!silly::h2_stream_end(owner.streams, session.streams, key, true));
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
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::add_trailer(response, "X-Job-Result", "ready") == silly::ResponseError.None);
    assert(silly::h2_stage_buffered_response(owner, session, key, response, "GET"));
    drive_h2(output, owner, connection, hooks, pair.reader, reject_peer);
    if !reject_peer {
        h2_reuse(output, owner, connection, hooks, pair.reader);
    }
}

fn h2_reuse(output: u8[>..]&, owner: silly::H2OwnerStorage&, connection: silly::Connection&,
    hooks: silly::HookState&, reader: silly_transport::Descriptor) {
    let session .= owner.connections[0];
    let old = owner.streams.slots[0].key;
    assert(owner.requests[0].terminal_bytes == 0);
    assert(owner.requests[0].header_block.len == 0);
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(key.slot == old.slot);
    assert(key.slot_generation == old.slot_generation + 1);
    owner.requests[key.slot] = silly::H2RequestSlot {
        head_valid: true,
        ..
    };
    silly::h2_track_open(session, key);
    assert(!silly::h2_stream_end(owner.streams, session.streams, key, true));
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
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::h2_stage_buffered_response(owner, session, key, response, "GET"));
    assert(owner.requests[key.slot].terminal_bytes == 0);
    var p = Projection {
        generation: key.slot_generation as i64,
        ..
    };
    start(output, p);
    var outcome = Outcome {
    };
    var driver = silly::NoState {
    };
    fn observed(state: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observe(outcome, event);
    }
    silly::h2_complete_request(owner, session, old, driver, hooks, silly::TransferOutcome.Cancelled, observed);
    assert(outcome.count == 0);
    assert(silly::h2_stream_current(owner.streams, key));
    row(output, "h2-stale-cancel", str("{\"name\":\"cancel\",\"args\":[", old.slot_generation, "]}"), p);
    session.settings.max_frame_size = 16384;
    var turn = h2_replay_turn(hooks);
    assert(silly::h2_schedule_output(owner, session));
    assert(session.offer.bytes[3] == 1);
    assert((session.offer.bytes[4] & 5) == 5);
    assert(silly::h2_write_ready(owner, session, connection, turn, driver, observed));
    capture(reader, session.offer.bytes[..session.offer.sent]);
    assert(outcome.count == 1);
    assert(outcome.delivered);
    p.delivered = outcome.delivered;
    row(output, "h2-reused-plain-complete", str("{\"name\":\"plain_complete\",\"args\":[", p.generation, ",0]}"), p);
}

fn drive_h2(output: u8[>..]&, owner: silly::H2OwnerStorage&, connection: silly::Connection&,
    hooks: silly::HookState&, reader: silly_transport::Descriptor, reject_peer: bool) {
    let request .= owner.requests[0];
    let session .= owner.connections[0];
    var p = h2_projection(request);
    start(output, p);
    var outcome = Outcome {
    };
    var driver = silly::NoState {
    };
    fn observed(state: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observe(outcome, event);
    }
    var turn = h2_replay_turn(hooks);
    session.window.send = 0;
    owner.streams.slots[0].window.send = 0;
    var trailing = false;
    var partial = false;
    for _ in request.header_block.len + 2 {
        if outcome.count != 0 {
            break;
        }
        assert(silly::h2_schedule_output(owner, session));
        let offer .= session.offer;
        let flags = offer.bytes[4];
        trailing = h2_trailing_fragment(offer.bytes[3], flags, trailing);
        let before = offer.sent;
        turn.options.work_bytes_per_turn = if trailing && !partial {
            1
        } else {
            1024
        };
        let accepted = min(offer.length - before, turn.options.work_bytes_per_turn);
        assert(silly::h2_write_ready(owner, session, connection, turn, driver, observed));
        assert(offer.sent - before == accepted);
        capture(reader, offer.bytes[before..offer.sent]);
        if reject_peer && !trailing && offer.sent == offer.length && (flags & 4) != 0 {
            session.settings.max_header_list_size = request.terminal_header_list - 1;
            silly::h2_enforce_peer_headers(owner, session, driver, hooks, observed);
            assert(outcome.count == 1);
            assert(outcome.cancelled);
            assert(!outcome.delivered);
            p.cancelled = outcome.cancelled;
            row(output, "h2-peer-limit", "{\"name\":\"cancel\",\"args\":[1]}", p);
            return;
        }
        if trailing {
            p.acknowledged += accepted;
            p.delivered = outcome.delivered;
            if (flags & 4) == 0 || offer.sent < offer.length {
                assert(outcome.count == 0);
            }
            progress(output, if !partial {
                    "h2-partial"
                } else {
                    "h2-fragment"
                }, p, accepted, false);
            if !partial {
                partial = true;
                turn.options.work_bytes_per_turn = 0;
                assert(silly::h2_write_ready(owner, session, connection, turn, driver, observed));
                assert(offer.sent == before + accepted);
                assert(outcome.count == 0);
                progress(output, "h2-retry", p, 0, false);
            }
        }
    }
    assert(p.acknowledged == p.terminal);
    assert(outcome.delivered);
    assert(outcome.count == 1);
}

fn h2_trailing_fragment(kind: u8, flags: u8, trailing: bool) -> bool {
    if trailing {
        assert(kind == 1 || kind == 9);
        if kind == 9 {
            assert((flags & 1) == 0);
        }
        return true;
    }
    return kind == 1 && (flags & 1) != 0;
}

fn h2_projection(request: silly::H2RequestSlot&) -> Projection {
    let trailer_block = request.terminal_bytes;
    assert(trailer_block > 8);
    return Projection {
        generation: 1,
        eligible: true,
        body: 0,
        terminal: trailer_block + ((trailer_block + 7) / 8) * 9
    };
}

fn h2_replay_turn(hooks: silly::HookState&) -> silly::H2Turn {
    return silly::H2Turn {
        options: silly::ServerOptions {
            work_bytes_per_turn: 1024,
            ..
        },
        hooks: hooks,
        ..
    };
}

fn h1_control(output: u8[>..]&, options: silly::ResponseWireOptions, include_trailer: bool) {
    row(output, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    var connection = silly::Connection {
        socket: pair.writer,
        generation: 1,
        request_generation: 1,
        completion_pending: true,
        ..
    };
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
    };
    stage_h1(connection, buffers, options, include_trailer);
    assert(connection.terminal_bytes == 0);
    let head_bytes = connection.head_bytes;
    let body_bytes = connection.body_bytes;
    assert(find(head[..head_bytes], "Trailer:") < 0);
    assert(find(head[..head_bytes], "Transfer-Encoding:") < 0);
    var p = Projection {
        generation: 1,
        body: body_bytes,
        ..
    };
    start(output, p);
    var outcome = Outcome {
    };
    var driver = silly::NoState {
    };
    fn observed(state: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observe(outcome, event);
    }
    silly::write_connection_observed(connection, head, body, head_bytes + body_bytes, driver, hooks, observed);
    capture(pair.reader, head[..head_bytes]);
    capture(pair.reader, body[..body_bytes]);
    assert(outcome.count == 1);
    assert(outcome.delivered);
    p.body = 0;
    p.delivered = outcome.delivered;
    row(output, "plain-control", str("{\"name\":\"plain_complete\",\"args\":[1,", body_bytes, "]}"), p);
    silly::release_connection(connection);
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    h1_trace(output);
    h2_trace(output);
    h1_trace(output, true);
    h2_trace(output, true);
    h1_control(output, silly::ResponseWireOptions {
            http_minor: 0,
            ..
        }, true);
    h1_control(output, silly::ResponseWireOptions {
            request_method: "HEAD",
            ..
        }, true);
    h1_control(output, silly::ResponseWireOptions {
        }, false);
    return output;
}
