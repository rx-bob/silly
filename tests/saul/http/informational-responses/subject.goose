namespace informational_subject;

import silly from "../../../..";
import hpack from "../../../../src/http2/hpack";

import std;

const HINTS: silly::HeaderView[1] = [silly::HeaderView { name: "Link", value: "</one>" }];
const EMPTY: silly::HeaderView[0] = [];
const FIRST_H1 = "HTTP/1.1 103 Early Hints\r\nLink: </one>\r\n\r\n";
const SECOND_H1 = "HTTP/1.1 102 Processing\r\n\r\n";
const FIRST_H2_BYTES = 15;
const SECOND_H2_BYTES = 6;

struct Outcome {
    count: i64 = 0,
    cancelled: bool = false,
}

fn observed(outcome: Outcome&, event: silly::ServerEvent) -> silly::HookResult {
    match event {
        TransferFinished finished => {
            outcome.count += 1;
            outcome.cancelled = finished.completion.transfer == silly::TransferOutcome.Cancelled;
        },
        _ => {},
    }
    return silly::HookResult.Ok;
}

struct Projection {
    generation: i64 = 0,
    target: silly::InformationalOutput = silly::InformationalOutput {},
    completed: i64 = 0,
    final_selected: i32 = 0,
    final_committed: bool = false,
    committed_status: i32 = 0,
    cancelled: bool = false,
    terminal: bool = false,
}

fn row(output: u8[>..]&, label: u8[:], action: u8[:], p: Projection) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"generation\":", p.generation,
        ",\"eligible\":", p.target.eligible, ",\"accepted\":", p.target.used,
        ",\"blocks\":", p.target.blocks, ",\"acknowledged\":", p.target.sent,
        ",\"completed\":", p.completed, ",\"final_selected\":", p.final_selected,
        ",\"final_committed\":", p.final_committed, ",\"committed_status\":", p.committed_status, ",\"cancelled\":", p.cancelled,
        ",\"terminal\":", p.terminal);
    for index in 8 {
        format(output, ",\"end", index + 1, "\":", p.target.ends[index]);
    }
    output.append("}}\n");
}

fn start(output: u8[>..]&, p: Projection, protocol: i64, selector: i64, first_opt_out: i64) {
    row(output, "start", str("{\"name\":\"start\",\"args\":[", p.generation, ",", protocol, ",", selector,
        ",", first_opt_out, "]}"), p);
}

fn offer(output: u8[>..]&, p: Projection, generation: i64, status: i32, field_count: i64, valid: bool, bytes: i64) {
    row(output, "offer", str("{\"name\":\"offer\",\"args\":[", generation, ",", status, ",",
        field_count, ",", valid, ",", bytes, "]}"), p);
}

fn progress(output: u8[>..]&, label: u8[:], p: Projection, bytes: i64, final: bool = false) {
    row(output, label, str("{\"name\":\"", if final { "final_advance" } else { "advance" },
        "\",\"args\":[", p.generation, ",", bytes, "]}"), p);
}

fn generation_action(output: u8[>..]&, label: u8[:], p: Projection, action: u8[:]) {
    row(output, label, str("{\"name\":\"", action, "\",\"args\":[", p.generation, "]}"), p);
}

fn selected(output: u8[>..]&, p: Projection) {
    row(output, "select-final", str("{\"name\":\"select_final\",\"args\":[", p.generation, ",200]}"), p);
}

fn capture(socket: silly_transport::Descriptor, bytes: u8[>..]&, count: i64) {
    var buffer: u8[256] = [0; 256];
    var remaining = count;
    while remaining > 0 {
        let read = silly_transport::read(socket, buffer[..min(remaining, buffer.len)]);
        assert(read.status == silly_transport::IoStatus.Ready && read.count > 0);
        bytes.append(buffer[..read.count]);
        remaining -= read.count;
    }
}

fn empty_socket(socket: silly_transport::Descriptor) {
    var buffer: u8[1] = [0];
    let read = silly_transport::read(socket, buffer);
    assert(read.status == silly_transport::IoStatus.WouldBlock);
}

fn h1_projection(connection: silly::Connection&, completed: i64, outcome: Outcome) -> Projection {
    return Projection {
        generation: connection.request_generation as i64,
        target: connection.informational,
        completed: completed,
        final_selected: connection.completion.status,
        final_committed: connection.response_started,
        committed_status: if connection.response_started { connection.completion.status } else { 0 },
        cancelled: outcome.cancelled,
        terminal: outcome.count > 0,
    };
}

fn count_heads(bytes: u8[:]) -> i64 {
    var count = 0;
    var at = 0;
    while at < bytes.len {
        let end = find(bytes[at..], "\r\n\r\n");
        if end < 0 { break; }
        count += 1;
        at += end + 4;
    }
    return count;
}

fn h1_trace(output: u8[>..]&, cancel: bool, enabled: bool) {
    row(output, "init", "[]", Projection {});
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    var bytes: u8[512] = [0; 512];
    var connection = silly::Connection {
        socket: pair.writer, generation: 1, request_generation: 1, phase: silly::ConnectionPhase.Reading,
        completion_pending: true, informational_bytes: bytes,
        informational: silly::InformationalOutput {
            cap: 512, policy: if enabled { silly::SendInformational.All } else { silly::SendInformational.ExceptH1 },
            minor: 1, ..
        },
        ..
    };
    let request = silly::Request { method: "GET", target: "/", .. };
    silly::check_informational_eligibility(connection.informational, request);
    var outcome = Outcome {};
    start(output, h1_projection(connection, 0, outcome), 1, if enabled { 1 } else { 0 }, 0);
    {
        var target = silly::InformationalOffer { state: connection.informational, bytes: bytes };
        let got = silly::publish_informational(target, 103, HINTS, 128);
        let wanted = if enabled { silly::InformationalResult.Accepted } else { silly::InformationalResult.Suppressed };
        assert(got == wanted);
    }
    offer(output, h1_projection(connection, 0, outcome), 1, 103, 1, true, FIRST_H1.len);
    if enabled {
        {
            var target = silly::InformationalOffer { state: connection.informational, bytes: bytes };
            assert(silly::publish_informational(target, 100, EMPTY, 128) == silly::InformationalResult.Invalid);
            assert(silly::publish_informational(target, 103, EMPTY, 128) == silly::InformationalResult.Suppressed);
        }
        offer(output, h1_projection(connection, 0, outcome), 1, 103, 0, true, FIRST_H1.len);
        {
            var target = silly::InformationalOffer { state: connection.informational, bytes: bytes };
            assert(silly::publish_informational(target, 102, EMPTY, 128) == silly::InformationalResult.Accepted);
        }
        offer(output, h1_projection(connection, 0, outcome), 1, 102, 0, true, SECOND_H1.len);
    }
    var hooks = silly::HookState {};
    var driver = silly::NoState {};
    fn observer(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observed(outcome, event);
    }
    var head: u8[512] = [0; 512];
    var body: u8[2] = [0; 2];
    var empty: u8[0] = [];
    let buffers = silly::ConnectionBuffers { input: empty, head: head, body: body, request: empty, staging: empty, hooks: hooks, .. };
    stage_h1(connection, buffers);
    selected(output, h1_projection(connection, 0, outcome));
    var wire: u8[>..] = [];
    if enabled {
        silly::write_connection_observed(connection, head, body, 4, driver, hooks, observer);
        capture(pair.reader, wire, 4);
        assert(wire == FIRST_H1[..4]);
        assert(connection.completion.wire_bytes == 4);
        assert(connection.head_sent == 0 && !connection.response_started && outcome.count == 0);
        progress(output, "h1-interim-partial", h1_projection(connection, count_heads(wire), outcome), 4);
        silly::write_connection_observed(connection, head, body, 0, driver, hooks, observer);
        empty_socket(pair.reader);
        assert(connection.completion.wire_bytes == wire.len);
        progress(output, "h1-retry", h1_projection(connection, count_heads(wire), outcome), 0);
        if cancel {
            silly::finish_transfer(connection, driver, hooks, silly::TransferOutcome.Cancelled, observer);
            assert(outcome.count == 1 && outcome.cancelled);
            generation_action(output, "h1-cancel", h1_projection(connection, count_heads(wire), outcome), "cancel");
            silly::release_connection(connection);
            return;
        }
        silly::write_connection_observed(connection, head, body, FIRST_H1.len - 4, driver, hooks, observer);
        capture(pair.reader, wire, FIRST_H1.len - 4);
        assert(wire == FIRST_H1);
        assert(connection.head_sent == 0 && !connection.response_started);
        progress(output, "h1-first-complete", h1_projection(connection, count_heads(wire), outcome), FIRST_H1.len - 4);
        silly::write_connection_observed(connection, head, body, SECOND_H1.len, driver, hooks, observer);
        capture(pair.reader, wire, SECOND_H1.len);
        assert(wire == str(FIRST_H1, SECOND_H1));
        assert(!connection.response_started && connection.head_sent == 0 && outcome.count == 0);
        progress(output, "h1-second-complete", h1_projection(connection, count_heads(wire), outcome), SECOND_H1.len);
    }
    let interim = wire.len;
    let completed = count_heads(wire);
    silly::write_connection_observed(connection, head, body, 1, driver, hooks, observer);
    capture(pair.reader, wire, 1);
    assert(wire[interim] == 'H');
    assert(connection.response_started && connection.completion.status == 200);
    assert(connection.completion.wire_bytes == wire.len);
    progress(output, "h1-final-positive", h1_projection(connection, completed, outcome), 1, true);
    let remaining = connection.head_bytes - connection.head_sent + connection.body_bytes;
    silly::write_connection_observed(connection, head, body, remaining, driver, hooks, observer);
    capture(pair.reader, wire, remaining);
    assert(starts_with(wire[interim..], "HTTP/1.1 200 OK\r\n"));
    assert(wire[wire.len - 2..] == "ok");
    assert(outcome.count == 1 && !outcome.cancelled);
    generation_action(output, "h1-delivered", h1_projection(connection, completed, outcome), "complete");
}

fn stage_h1(connection: silly::Connection&, buffers: silly::ConnectionBuffers) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var payload: u8[>..] = [];
    var response = silly::Response { limits: silly::Limits {}, header_fields: fields, header_bytes: storage, output: payload, .. };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::stage_reply(connection, buffers, response, silly::ResponseWireOptions {}, buffers.head.len) == silly::ResponseError.None);
}

fn h2_projection(owner: silly::H2OwnerStorage&, key: silly::H2StreamKey, completed: i64, outcome: Outcome) -> Projection {
    let request .= owner.requests[key.slot];
    return Projection {
        generation: key.slot_generation as i64,
        target: request.informational,
        completed: completed,
        final_selected: request.completion.status,
        final_committed: request.response_started,
        committed_status: if request.response_started { request.completion.status } else { 0 },
        cancelled: outcome.cancelled,
        terminal: outcome.count > 0,
    };
}

fn h2_trace(output: u8[>..]&, cancel: bool, enabled: bool = true) {
    row(output, "init", "[]", Projection {});
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    defer silly_transport::close(pair.writer);
    var connection = silly::Connection { socket: pair.writer, generation: 1, .. };
    var hooks = silly::HookState {};
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState { generation: 1, .. }];
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {}];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {}];
    var request_bytes: u8[2] = [0; 2];
    var response_bytes: u8[2] = [0; 2];
    var informational_bytes: u8[silly::INFORMATIONAL_BYTES_MAX] = [0; silly::INFORMATIONAL_BYTES_MAX];
    var streams = silly::H2StreamOwner {};
    silly::h2_stream_owner_init(streams, slots);
    var physical: silly::Connection[0] = [];
    var bytes: u8[0] = [];
    var poll: i32[0] = [];
    var storage = silly::ServerStorage {
        connections: physical, input: bytes, head: bytes, body: bytes, request: bytes, staging: bytes,
        fds: poll, interests: poll, events: poll, hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: sessions, requests: requests, request_payload: request_bytes, response_payload: response_bytes,
            informational_payload: informational_bytes, streams: copy(streams), ..
        },
        ..
    };
    let owner .= storage.http2;
    let session .= owner.connections[0];
    session.settings.max_frame_size = 4;
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    assert(key.slot == 0);
    owner.requests[0].head_valid = true;
    silly::h2_track_open(session, key);
    assert(!silly::h2_stream_end(owner.streams, session.streams, key, true));
    owner.requests[0].informational = silly::InformationalOutput {
        cap: silly::INFORMATIONAL_BYTES_MAX, policy: if enabled { silly::SendInformational.ExceptH1 } else { silly::SendInformational.None }, http2: true,
        peer_limit: 4096, ..
    };
    let request = silly::Request { method: "GET", target: "/", .. };
    silly::check_informational_eligibility(owner.requests[0].informational, request);
    var outcome = Outcome {};
    start(output, h2_projection(owner, key, 0, outcome), 2, if enabled { 0 } else { 2 }, 0);
    {
        var target = silly::InformationalOffer { state: owner.requests[0].informational, bytes: owner.informational_payload };
        let result = silly::publish_informational(target, 103, HINTS, 128);
        let wanted = if enabled { silly::InformationalResult.Accepted } else { silly::InformationalResult.Suppressed };
        assert(result == wanted);
    }
    offer(output, h2_projection(owner, key, 0, outcome), 1, 103, 1, true, FIRST_H2_BYTES);
    {
        var target = silly::InformationalOffer { state: owner.requests[0].informational, bytes: owner.informational_payload };
        let result = silly::publish_informational(target, 102, EMPTY, 128);
        let wanted = if enabled { silly::InformationalResult.Accepted } else { silly::InformationalResult.Suppressed };
        assert(result == wanted);
    }
    offer(output, h2_projection(owner, key, 0, outcome), 1, 102, 0, true, SECOND_H2_BYTES);
    stage_h2(owner, session, key);
    selected(output, h2_projection(owner, key, 0, outcome));
    drive_h2(output, owner, connection, hooks, pair.reader, key, cancel, enabled);
    h2_reuse(output, storage, key);
}

fn stage_h2(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&, key: silly::H2StreamKey) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var payload: u8[>..] = [];
    var response = silly::Response { limits: silly::Limits {}, header_fields: fields, header_bytes: storage, output: payload, .. };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::h2_stage_buffered_response(owner, session, key, response, "GET"));
    silly::h2_mark_ready(owner, session, key);
}

fn field_is(fields: hpack::HpackFields&, index: i64, name: u8[:], value: u8[:]) -> bool {
    let field = fields.fields[index];
    return fields.bytes[field.name_offset..field.name_offset + field.name_length] == name
        && fields.bytes[field.value_offset..field.value_offset + field.value_length] == value;
}

fn h2_payload_received(frame: u8[:]) -> i64 {
    if frame.len <= 9 { return 0; }
    return frame.len - 9;
}

fn drive_h2(output: u8[>..]&, owner: silly::H2OwnerStorage&, connection: silly::Connection&, hooks: silly::HookState&,
    reader: silly_transport::Descriptor, key: silly::H2StreamKey, cancel: bool, enabled: bool) {
    let session .= owner.connections[0];
    var turn = silly::H2Turn { options: silly::ServerOptions { work_bytes_per_turn: 1024, .. }, hooks: hooks, .. };
    var outcome = Outcome {};
    var driver = silly::NoState {};
    fn observer(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observed(outcome, event);
    }
    session.window.send = 0;
    owner.streams.slots[0].window.send = 0;
    var decoder = hpack::HpackDecoder {};
    var encoded: u8[>..] = [];
    var completed: i64 = 0;
    var wire_total: i64 = 0;
    for fragment in 16 {
        if completed == 2 || !enabled { break; }
        assert(silly::h2_schedule_output(owner, session));
        assert(session.offer.informational && !session.offer.end_stream);
        let before = session.offer.sent;
        assert(before == 0);
        var frame: u8[>..] = [];
        let frame_size = session.offer.length;
        if fragment == 0 {
            turn.options.work_bytes_per_turn = 1;
            assert(silly::h2_write_ready(owner, session, connection, turn, driver, observer));
            capture(reader, frame, 1);
            wire_total += 1;
            assert(owner.requests[0].completion.wire_bytes == wire_total);
            assert(session.offer.sent == 1 && owner.requests[0].informational.sent == 0);
            assert(outcome.count == 0 && !owner.requests[0].response_started);
            progress(output, "h2-interim-fragment-header", h2_projection(owner, key, completed, outcome), 0);
            turn.options.work_bytes_per_turn = 0;
            assert(silly::h2_write_ready(owner, session, connection, turn, driver, observer));
            empty_socket(reader);
            assert(session.offer.sent == 1 && owner.requests[0].completion.wire_bytes == wire_total);
            progress(output, "h2-retry", h2_projection(owner, key, completed, outcome), 0);
            turn.options.work_bytes_per_turn = 9;
            assert(silly::h2_write_ready(owner, session, connection, turn, driver, observer));
            capture(reader, frame, 9);
            wire_total += 9;
            assert(owner.requests[0].informational.sent == 1);
            progress(output, "h2-interim-partial-payload", h2_projection(owner, key, completed, outcome), 1);
            if cancel {
                silly::h2_complete_request(owner, session, key, driver, hooks, silly::TransferOutcome.Cancelled, observer);
                assert(owner.requests[0].cancelled && outcome.count == 0);
                assert(silly::h2_stream_current(owner.streams, key));
                assert(session.offer.sent == 10 && !silly::h2_offer_empty(session.offer));
                assert(owner.requests[0].informational.scheduled < FIRST_H2_BYTES);
                assert(!silly::h2_slot_ready(owner, session, key.slot));
            }
        }
        let prefix = frame.len;
        turn.options.work_bytes_per_turn = 1024;
        assert(silly::h2_write_ready(owner, session, connection, turn, driver, observer));
        capture(reader, frame, frame_size - prefix);
        wire_total += frame.len - prefix;
        assert(owner.requests[0].completion.wire_bytes == wire_total);
        assert(frame.len == frame_size);
        let flags = frame[4];
        assert(frame[0] == 0 && frame[1] == 0 && frame[2] == (frame.len - 9) as u8);
        assert(frame[5..9] == "\0\0\0\x01");
        assert((flags & 1) == 0);
        assert(frame[3] == (if encoded.len == 0 { 1 } else { 9 }));
        encoded.append(frame[9..]);
        if (flags & 4) != 0 {
            var decoded = hpack::HpackFields {};
            assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
            if completed == 0 {
                assert(encoded.len == FIRST_H2_BYTES);
                assert(decoded.fields.len == 2 && field_is(decoded, 0, ":status", "103") && field_is(decoded, 1, "link", "</one>"));
            } else {
                assert(encoded.len == SECOND_H2_BYTES);
                assert(decoded.fields.len == 1 && field_is(decoded, 0, ":status", "102"));
            }
            completed += 1;
            encoded.clear();
        }
        assert(!owner.requests[0].response_started);
        assert(session.window.send == 0 && owner.streams.slots[0].window.send == 0);
        let payload_progress = h2_payload_received(frame) - max(0, prefix - 9);
        if cancel && completed == 1 {
            assert(outcome.count == 1 && outcome.cancelled);
            assert(!silly::h2_stream_current(owner.streams, key));
            assert(owner.requests[0].informational.sent == FIRST_H2_BYTES);
            assert(owner.requests[0].informational.scheduled == FIRST_H2_BYTES);
            assert(owner.requests[0].informational.used == FIRST_H2_BYTES + SECOND_H2_BYTES);
            assert(!silly::h2_schedule_output(owner, session));
            empty_socket(reader);
            let projection = h2_projection(owner, key, completed, outcome);
            row(output, "h2-drain-cancel", str("{\"name\":\"advance_cancel\",\"args\":[",
                projection.generation, ",", payload_progress, "]}"), projection);
            return;
        }
        assert(outcome.count == 0);
        if cancel {
            assert(owner.requests[0].cancelled && silly::h2_stream_current(owner.streams, key));
            assert(owner.requests[0].informational.scheduled <= FIRST_H2_BYTES);
        }
        progress(output, "h2-interim-fragment", h2_projection(owner, key, completed, outcome), payload_progress);
    }
    if enabled {
        assert(completed == 2 && owner.requests[0].informational.sent == FIRST_H2_BYTES + SECOND_H2_BYTES);
    } else {
        assert(completed == 0 && owner.requests[0].informational.sent == 0);
    }
    assert(silly::h2_schedule_output(owner, session));
    assert(!session.offer.informational);
    var final_bytes: u8[>..] = [];
    turn.options.work_bytes_per_turn = 1;
    assert(silly::h2_write_ready(owner, session, connection, turn, driver, observer));
    capture(reader, final_bytes, 1);
    assert(owner.requests[0].response_started && owner.requests[0].completion.status == 200);
    assert(outcome.count == 0);
    progress(output, "h2-final-positive", h2_projection(owner, key, completed, outcome), 1, true);
    for _ in 16 {
        if outcome.count != 0 { break; }
        assert(silly::h2_schedule_output(owner, session));
        let remaining = session.offer.length - session.offer.sent;
        turn.options.work_bytes_per_turn = 1024;
        assert(silly::h2_write_ready(owner, session, connection, turn, driver, observer));
        capture(reader, final_bytes, remaining);
    }
    assert(outcome.count == 1 && !outcome.cancelled);
    // Decode final from the actual received frame sequence, not the staged header block.
    var at: i64 = 0;
    while at < final_bytes.len {
        let length = final_bytes[at + 2] as i64;
        assert(final_bytes[at + 5..at + 9] == "\0\0\0\x01");
        assert(final_bytes[at + 3] == (if at == 0 { 1 } else { 9 }));
        encoded.append(final_bytes[at + 9..at + 9 + length]);
        at += length + 9;
    }
    var final_fields = hpack::HpackFields {};
    assert(hpack::decode(decoder, encoded, final_fields) == hpack::HpackResult.Ok);
    assert(field_is(final_fields, 0, ":status", "200"));
    generation_action(output, "h2-delivered", h2_projection(owner, key, completed, outcome), "complete");
}

fn h2_reuse(output: u8[>..]&, storage: silly::ServerStorage&, old: silly::H2StreamKey) {
    let owner .= storage.http2;
    let session .= owner.connections[0];
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(key.slot == old.slot && key.slot_generation == old.slot_generation + 1);
    owner.requests[key.slot] = silly::H2RequestSlot {
        completion: silly::CompletionData { execution: silly::ExecutionOutcome.Queued, .. },
        execution_deadline: 100,
        head_valid: true,
        informational: silly::InformationalOutput { cap: 512, policy: silly::SendInformational.ExceptH1, http2: true, .. },
        ..
    };
    let request = silly::Request { method: "GET", target: "/", .. };
    silly::check_informational_eligibility(owner.requests[key.slot].informational, request);
    silly::h2_track_open(session, key);
    let outcome = Outcome {};
    start(output, h2_projection(owner, key, 0, outcome), 2, 0, 0);
    var executor = silly::ExecutorOwner { owner: 0, .. };
    var reply = silly::ExecReply<silly::IoOwner0> {
        key: silly::TransferKey {
            owner: 0, slot: old.slot, connection_generation: old.connection_generation,
            request_generation: old.slot_generation, stream_id: old.stream_id,
        },
        informational: true,
        ..
    };
    reply.head.append([32, 8, 3, '1', '0', '2']);
    assert(!silly::apply_h2_executor_reply(storage, silly::ServerOptions {}, executor, reply, 0, silly::default_response_error));
    assert(silly::h2_stream_current(owner.streams, key));
    assert(owner.requests[key.slot].informational.used == 0);
    offer(output, h2_projection(owner, key, 0, outcome), old.slot_generation as i64, 102, 0, true, SECOND_H2_BYTES);
}

const OPT_ONE = [silly::HeaderView { name: "no-EARLY-hints", value: " 1\t" }];
const OPT_ZERO = [silly::HeaderView { name: "No-Early-Hints", value: "0" }];
const OPT_ZERO_ONE = [silly::HeaderView { name: "No-Early-Hints", value: "01" }];
const OPT_FIRST_ZERO = [silly::HeaderView { name: "No-Early-Hints", value: "0" },
    silly::HeaderView { name: "no-early-hints", value: "1" }];
const OPT_FIRST_ONE = [silly::HeaderView { name: "No-Early-Hints", value: "1" },
    silly::HeaderView { name: "no-early-hints", value: "0" }];

fn policy_case(output: u8[>..]&, protocol: i64, selector: i64, headers: silly::HeaderView[:],
    first_opt_out: i64, expected: bool) {
    row(output, "init", "[]", Projection {});
    var bytes: u8[512] = [0; 512];
    var target = silly::InformationalOutput {
        cap: bytes.len,
        policy: match selector {
            0 => silly::SendInformational.ExceptH1,
            1 => silly::SendInformational.All,
            _ => silly::SendInformational.None,
        },
        minor: if protocol == 0 { 0 } else { 1 },
        http2: protocol == 2,
        peer_limit: 4096,
        ..
    };
    let request = silly::Request { method: "GET", target: "/", headers: headers, .. };
    silly::check_informational_eligibility(target, request);
    assert(target.eligible == expected);
    start(output, Projection { generation: 1, target: target, .. }, protocol, selector, first_opt_out);
    {
        var planned = silly::InformationalOffer { state: target, bytes: bytes };
        let result = silly::publish_informational(planned, 103, HINTS, 128);
        let expected_result = if expected { silly::InformationalResult.Accepted } else { silly::InformationalResult.Suppressed };
        assert(result == expected_result);
    }
    offer(output, Projection { generation: 1, target: target, .. }, 1, 103, 1, true,
        if protocol == 2 { FIRST_H2_BYTES } else { FIRST_H1.len });
}

fn policy_matrix(output: u8[>..]&) {
    // Explicit truth table, independent of the policy operation under test.
    policy_case(output, 0, 0, EMPTY, 0, false);
    policy_case(output, 0, 1, EMPTY, 0, false);
    policy_case(output, 0, 2, EMPTY, 0, false);
    policy_case(output, 1, 0, EMPTY, 0, false);
    policy_case(output, 1, 1, EMPTY, 0, true);
    policy_case(output, 1, 2, EMPTY, 0, false);
    policy_case(output, 2, 0, EMPTY, 0, true);
    policy_case(output, 2, 1, EMPTY, 0, true);
    policy_case(output, 2, 2, EMPTY, 0, false);
    for protocol in 1..3 {
        let selector = if protocol == 1 { 1 } else { 0 };
        policy_case(output, protocol, selector, OPT_ONE, 1, false);
        policy_case(output, protocol, selector, OPT_ZERO, 2, true);
        policy_case(output, protocol, selector, OPT_ZERO_ONE, 3, true);
        policy_case(output, protocol, selector, OPT_FIRST_ZERO, 2, true);
        policy_case(output, protocol, selector, OPT_FIRST_ONE, 1, false);
    }
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    h1_trace(output, false, true);
    h1_trace(output, true, true);
    h1_trace(output, false, false);
    h2_trace(output, false);
    h2_trace(output, true);
    h2_trace(output, false, false);
    policy_matrix(output);
    return output;
}
