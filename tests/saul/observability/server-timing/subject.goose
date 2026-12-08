namespace server_timing_subject;

import silly from "../../../..";

import std;

struct Projection {
    generation: i64 = 0,
    mode: i64 = 0,
    h2: bool = false,
    chunked: bool = false,
    early: bool = false,
    pending: bool = false,
    head: bool = false,
    remaining: i64 = 0,
    producer: bool = false,
    early_time: i64 = 0,
    frozen: bool = false,
    duration: i64 = 0,
    cancelled: bool = false,
}

fn row(out: u8[>..]&, label: u8[:], action: u8[:], p: Projection) {
    format(out, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"generation\":", p.generation,
        ",\"mode\":", p.mode, ",\"h2\":", p.h2, ",\"chunked\":", p.chunked, ",\"early\":", p.early,
        ",\"pending\":", p.pending, ",\"head\":", p.head, ",\"remaining\":", p.remaining,
        ",\"producer\":", p.producer, ",\"early_time\":", p.early_time, ",\"frozen\":", p.frozen,
        ",\"duration\":", p.duration, ",\"cancelled\":", p.cancelled, "}}\n");
}

fn reserve(out: u8[>..]&, p: Projection, h11: bool, base_chunked: bool, eligible: bool) {
    row(out, "reserve", str("{\"name\":\"reserve\",\"args\":[", p.generation, ",", p.mode, ",", p.h2, ",", h11,
        ",", base_chunked, ",", eligible, ",", p.remaining, ",", p.producer, ",", p.early_time, "]}"), p);
}

fn advance(out: u8[>..]&, label: u8[:], p: Projection, count: i64, time: i64) {
    row(out, label, str("{\"name\":\"advance\",\"args\":[", p.generation, ",", p.head, ",", count, ",",
        p.producer, ",", time, "]}"), p);
}

fn metric(value: u8[:]) -> i64 {
    let marker = "response;dur=";
    let start = find(value, marker);
    if start < 0 {
        return -1;
    }
    var duration: i64 = 0;
    var position = start + marker.len;
    while position < value.len && value[position] >= '0' && value[position] <= '9' {
        duration = duration * 10 + value[position] - '0';
        position += 1;
    }
    return duration;
}

fn h1_projection(connection: silly::Connection&, bytes: u8[:], mode: i64) -> Projection {
    let head = bytes[..connection.head_bytes];
    let suffix = bytes[connection.head_bytes..connection.head_bytes + connection.terminal_bytes];
    let measured = metric(suffix);
    return Projection {
        generation: connection.request_generation as i64,
        mode: mode,
        chunked: find(head, "Transfer-Encoding: chunked") >= 0,
        early: find(head, "Server-Timing: ") >= 0,
        pending: connection.timing_pending && connection.phase != silly::ConnectionPhase.Free,
        head: connection.head_sent == connection.head_bytes,
        remaining: connection.body_bytes - connection.body_sent,
        producer: true,
        early_time: max(0, connection.timing[0].final_ms),
        frozen: measured >= 0,
        duration: max(0, measured),
        cancelled: connection.phase == silly::ConnectionPhase.Free,
        ..
    };
}

fn capture(reader: silly_transport::Descriptor, expected: u8[:]) {
    var bytes: u8[1024] = [0; 1024];
    var offset: i64 = 0;
    while offset < expected.len {
        let progress = silly_transport::read(reader, bytes[..min(bytes.len, expected.len - offset)]);
        assert(progress.status == silly_transport::IoStatus.Ready);
        assert(progress.count > 0);
        assert(expected[offset..offset + progress.count] == bytes[..progress.count]);
        offset += progress.count;
    }
}

fn h1_trace(out: u8[>..]&, mode: silly::ServerTiming, mode_id: i64, method: u8[:],
    payload: u8[:], cancel: bool = false) {
    row(out, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    var connection = silly::Connection {
        socket: pair.writer,
        ..
    };
    connection.response_policy.server_timing = mode;
    var timing: silly::TimingFacts[1] = [silly::TimingFacts {
            accepted_ms: 1,
            request_ms: 2,
            head_ms: 3,
            body_ms: 5,
            ..
        }];
    connection.timing = timing;
    var hooks = silly::HookState {
    };
    var head: u8[1024] = [0; 1024];
    var body: u8[8] = [0; 8];
    var absent: u8[0] = [];
    let buffers = silly::ConnectionBuffers {
        input: absent,
        head: head,
        body: body,
        request: absent,
        staging: absent,
        hooks: hooks,
    };
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, payload) == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::stage_reply(connection, buffers, response, silly::ResponseWireOptions {
            request_method: method,
            ..
        }, head.len, 10) == silly::ResponseError.None);
    reserve(out, h1_projection(connection, head, mode_id), true, false, method != "HEAD");
    h1_acks(out, connection, buffers, pair.reader, mode_id, cancel);
}

fn h1_acks(out: u8[>..]&, connection: silly::Connection&, buffers: silly::ConnectionBuffers,
    reader: silly_transport::Descriptor, mode_id: i64, cancel: bool) {
    let head .= buffers.head;
    let body .= buffers.body;
    assert(!silly::freeze_h1_timing(connection, head, silly::WireStatus.Blocked, 11));
    var cursor = silly::WireCursor {
    };
    let parts = silly::WireParts {
        prefix: head[..connection.head_bytes],
        payload: body[..connection.body_bytes],
        ..
    };
    let head_ack = silly::write_wire(connection.socket, cursor, parts, connection.head_bytes);
    capture(reader, parts.prefix);
    connection.head_sent = cursor.prefix_sent;
    connection.body_sent = cursor.payload_sent;
    silly::freeze_h1_timing(connection, head, head_ack.status, 12);
    advance(out, "h1-head-ack", h1_projection(connection, head, mode_id), 0, 12);
    if cancel {
        silly::release_connection(connection);
        row(out, "h1-cancel", str("{\"name\":\"cancel\",\"args\":[", connection.request_generation, "]}"),
            h1_projection(connection, head, mode_id));
        return;
    }
    let amount = connection.body_bytes;
    let body_ack = silly::write_wire(connection.socket, cursor, parts, amount);
    capture(reader, parts.payload);
    connection.body_sent = cursor.payload_sent;
    silly::freeze_h1_timing(connection, head, body_ack.status, 31);
    advance(out, if mode_id == 2 && amount > 0 {
            "h1-enforced-payload-ack"
        } else {
            "h1-payload-ack"
        }, h1_projection(connection, head, mode_id), amount, 31);
    let frozen = head[connection.head_bytes..connection.head_bytes + connection.terminal_bytes];
    if frozen.len > 0 {
        var terminal_cursor = silly::WireCursor {
            prefix_sent: connection.head_bytes,
            payload_sent: connection.body_bytes,
            ..
        };
        let terminal_parts = silly::WireParts {
            prefix: parts.prefix,
            payload: parts.payload,
            suffix: frozen,
            ..
        };
        let partial = silly::write_wire(connection.socket, terminal_cursor, terminal_parts, 1);
        assert(partial.count == 1);
        capture(reader, frozen[..1]);
        assert(!silly::freeze_h1_timing(connection, head, partial.status, 90));
        assert(terminal_cursor.suffix_sent == 1);
        let rest = silly::write_wire(connection.socket, terminal_cursor, terminal_parts, frozen.len);
        assert(rest.status == silly::WireStatus.Complete);
        capture(reader, frozen[1..]);
    }
    silly::freeze_h1_timing(connection, head, silly::WireStatus.Complete, 90);
    advance(out, "h1-retry", h1_projection(connection, head, mode_id), 0, 90);
    silly::release_connection(connection);
}

fn h2_projection(request: silly::H2RequestSlot&, generation: i64) -> Projection {
    let main_end = request.header_block.len - request.terminal_bytes;
    var decoder = hpack::HpackDecoder {
    };
    var fields = hpack::HpackFields {
    };
    assert(hpack::decode(decoder, request.header_block[..main_end], fields) == hpack::HpackResult.Ok);
    var early = false;
    for field in fields.fields {
        if hpack::field_name(fields, field) == "server-timing" {
            early = true;
        }
    }
    var duration: i64 = -1;
    if request.terminal_bytes > 0 {
        fields.fields.clear();
        fields.bytes.clear();
        assert(hpack::decode(decoder, request.header_block[main_end..], fields) == hpack::HpackResult.Ok);
        for field in fields.fields {
            if hpack::field_name(fields, field) == "server-timing" {
                duration = metric(hpack::field_value(fields, field));
            }
        }
    }
    return Projection {
        generation: generation,
        mode: 1,
        h2: true,
        early: early,
        pending: request.timing_pending,
        head: request.header_started && request.header_sent >= main_end,
        remaining: request.response_count - request.response_sent,
        producer: request.output_finished,
        early_time: request.timing[0].final_ms,
        frozen: duration >= 0,
        duration: max(0, duration),
        cancelled: request.cancelled,
        ..
    };
}

fn ack_h2(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&, connection: silly::Connection&,
    reader: silly_transport::Descriptor, stamp: i64, budget: i64 = 65536) {
    var driver = silly::NoState {
    };
    var hooks = silly::HookState {
    };
    var turn = silly::H2Turn {
        options: silly::ServerOptions {
            work_bytes_per_turn: budget,
            ..
        },
        hooks: hooks,
        now: stamp,
        timing_stamp: stamp,
        ..
    };
    let before = session.offer.sent;
    let offered = session.offer.bytes;
    assert(silly::h2_write_ready(owner, session, connection, turn, driver, silly::no_server_observer));
    capture(reader, offered[before..session.offer.sent]);
}

fn h2_trace(out: u8[>..]&) {
    row(out, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    defer silly_transport::close(pair.writer);
    var connection = silly::Connection {
        socket: pair.writer,
        generation: 1,
        ..
    };
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
            generation: 1,
            ..
        }];
    var requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
        }; 2];
    var slots: silly::H2StreamSlot[2] = [silly::H2StreamSlot {
        }; 2];
    var request_bytes: u8[4] = [0; 4];
    var response_bytes: u8[4] = [0; 4];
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
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    assert(key.slot == 0);
    silly::h2_track_open(session, key);
    assert(!silly::h2_stream_end(owner.streams, session.streams, key, true));
    let request .= owner.requests[0];
    request.policy.server_timing = silly::ServerTiming.On;
    var timing: silly::TimingFacts[1] = [silly::TimingFacts {
            accepted_ms: 1,
            request_ms: 2,
            head_ms: 3,
            body_ms: 5,
            ..
        }];
    request.timing = timing;
    stage_body(owner, session, key, "ok", 10);
    var sibling_timing: silly::TimingFacts[1] = [silly::TimingFacts {
            accepted_ms: 1,
            request_ms: 6,
            head_ms: 7,
            body_ms: 7,
            ..
        }];
    owner.requests[1].timing = sibling_timing;
    h2_acks(out, owner, session, key, connection, pair.reader);
}

fn h2_acks(out: u8[>..]&, owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&,
    key: silly::H2StreamKey, connection: silly::Connection&, reader: silly_transport::Descriptor) {
    let request .= owner.requests[key.slot];
    let generation = key.slot_generation as i64;
    reserve(out, h2_projection(request, generation), false, false, true);
    session.window.send = 0;
    owner.streams.slots[0].window.send = 0;
    assert(silly::h2_schedule_slot(owner, session, 0));
    assert(session.offer.bytes[3] == 1);
    assert((session.offer.bytes[4] & 1) == 0);
    ack_h2(owner, session, connection, reader, 12);
    assert(!silly::h2_schedule_slot(owner, session, 0));
    silly::h2_freeze_timing(request, session.settings.max_header_list_size, 12);
    advance(out, "h2-zero-credit", h2_projection(request, generation), 0, 12);
    exercise_sibling(owner, session, key, connection, reader);
    assert(request.timing_pending);
    assert(request.timing[0].terminal_ms < 0);
    assert(request.response_sent == 0);
    session.window.send = 2;
    owner.streams.slots[0].window.send = 2;
    assert(silly::h2_schedule_slot(owner, session, 0));
    assert(session.offer.bytes[3] == 0);
    assert((session.offer.bytes[4] & 1) == 0);
    ack_h2(owner, session, connection, reader, 31);
    assert(request.response_sent == 2);
    session.settings.max_frame_size = 8;
    assert(silly::h2_schedule_slot(owner, session, 0));
    advance(out, "h2-payload-ack", h2_projection(request, generation), request.response_sent, 31);
    assert(session.offer.bytes[3] == 1);
    assert((session.offer.bytes[4] & 1) != 0);
    assert((session.offer.bytes[4] & 4) == 0);
    let offered = session.offer.bytes;
    ack_h2(owner, session, connection, reader, 40, 1);
    assert(silly::h2_schedule_output(owner, session));
    assert(session.offer.bytes == offered);
    silly::h2_freeze_timing(request, session.settings.max_header_list_size, 90);
    advance(out, "h2-retry", h2_projection(request, generation), 0, 90);
    ack_h2(owner, session, connection, reader, 90);
    assert(silly::h2_stream_current(owner.streams, key));
    var fragments: i64 = 0;
    while silly::h2_stream_current(owner.streams, key) {
        assert(fragments < 64);
        assert(silly::h2_schedule_output(owner, session));
        assert(session.offer.bytes[3] == 9);
        assert((session.offer.bytes[4] & 1) == 0);
        let end = (session.offer.bytes[4] & 4) != 0;
        ack_h2(owner, session, connection, reader, 90);
        assert(silly::h2_stream_current(owner.streams, key) != end);
        fragments += 1;
    }
    assert(fragments > 0);
}

fn stage_body(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&,
    key: silly::H2StreamKey, body: u8[:], stamp: i64) {
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var payload: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: headers,
        output: payload,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, body) == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::h2_stage_buffered_response(owner, session, key, response, "GET", silly::H2StageTiming {
            cap: 1024,
            stamp: stamp,
            ..
        }));
}

fn exercise_sibling(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&, held: silly::H2StreamKey,
    connection: silly::Connection&, reader: silly_transport::Descriptor) {
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(key.slot == 1);
    assert(silly::h2_stream_current(owner.streams, held));
    silly::h2_track_open(session, key);
    assert(!silly::h2_stream_end(owner.streams, session.streams, key, true));
    let request .= owner.requests[key.slot];
    request.policy.server_timing = silly::ServerTiming.On;
    stage_body(owner, session, key, "", 20);
    owner.streams.slots[key.slot].window.send = 0;
    assert(silly::h2_schedule_slot(owner, session, key.slot));
    ack_h2(owner, session, connection, reader, 41);
    assert(silly::h2_schedule_slot(owner, session, key.slot));
    let observed = h2_projection(request, key.slot_generation as i64);
    assert(observed.early);
    assert(observed.frozen);
    assert(observed.duration == 21);
    assert((session.offer.bytes[4] & 1) != 0);
    ack_h2(owner, session, connection, reader, 42);
    var hooks = silly::HookState {
    };
    var driver = silly::NoState {
    };
    assert(!silly::h2_stream_current(owner.streams, key));
    let next = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 5);
    assert(next.slot == key.slot);
    assert(next.slot_generation > key.slot_generation);
    silly::reset_h2_request_slot(owner.requests[next.slot]);
    silly::h2_track_open(session, next);
    assert(owner.requests[next.slot].timing[0].terminal_ms < 0);
    silly::h2_complete_request(owner, session, key, driver, hooks,
        silly::TransferOutcome.Cancelled, silly::no_server_observer);
    assert(silly::h2_stream_current(owner.streams, next));
    silly::h2_complete_request(owner, session, next, driver, hooks,
        silly::TransferOutcome.Cancelled, silly::no_server_observer);
}

fn trace() -> u8[>..] {
    var out: u8[>..] = [];
    h1_trace(out, silly::ServerTiming.Off, 0, "GET", "ok");
    h1_trace(out, silly::ServerTiming.On, 1, "GET", "ok");
    h1_trace(out, silly::ServerTiming.Enforce, 2, "GET", "ok");
    h1_trace(out, silly::ServerTiming.Enforce, 2, "GET", "");
    h1_trace(out, silly::ServerTiming.Enforce, 2, "HEAD", "ok");
    h1_trace(out, silly::ServerTiming.Enforce, 2, "GET", "ok", true);
    h2_trace(out);
    return out;
}
