namespace informational_subject;

import hpack from "../../../../src/http2/hpack";
import silly from "../../../..";

import std;

import.subject_common;

struct H2Drive {
    owner: silly::H2OwnerStorage&,
    connection: silly::Connection&,
    hooks: silly::HookState&,
    reader: silly_transport::Descriptor,
    key: silly::H2StreamKey,
    cancel: bool,
    enabled: bool,
    outcome: Outcome = Outcome {
    },
    completed: i64 = 0,
    wire_total: i64 = 0,
    decoder: hpack::HpackDecoder = hpack::HpackDecoder {
    },
}

fn h2_write(drive: H2Drive&, budget: i64) {
    let session .= drive.owner.connections[0];
    var turn = silly::H2Turn {
        options: silly::ServerOptions {
            work_bytes_per_turn: budget,
            ..
        },
        hooks: drive.hooks,
        ..
    };
    var driver = silly::NoState {
    };
    fn observer(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        return observed(drive.outcome, event);
    }
    assert(silly::h2_write_ready(drive.owner, session, drive.connection, turn, driver, observer));
}

fn drive_h2(output: u8[>..]&, drive: H2Drive&) {
    let session .= drive.owner.connections[0];
    session.window.send = 0;
    drive.owner.streams.slots[0].window.send = 0;
    var encoded: u8[>..] = [];
    if h2_interim_fragments(output, drive, encoded) {
        return;
    }
    h2_final(output, drive, encoded);
}

fn h2_interim_fragments(output: u8[>..]&, drive: H2Drive&, encoded: u8[>..]&) -> bool {
    let session .= drive.owner.connections[0];
    for fragment in 16 {
        if drive.completed == 2 || !drive.enabled {
            break;
        }
        assert(silly::h2_schedule_output(drive.owner, session));
        assert(session.offer.informational);
        assert(!session.offer.end_stream);
        let before = session.offer.sent;
        assert(before == 0);
        var frame: u8[>..] = [];
        let frame_size = session.offer.length;
        if fragment == 0 {
            h2_first_fragment(output, drive, frame);
        }
        let prefix = frame.len;
        h2_write(drive, 1024);
        capture(drive.reader, frame, frame_size - prefix);
        drive.wire_total += frame.len - prefix;
        assert(drive.owner.requests[0].completion.wire_bytes == drive.wire_total);
        assert(frame.len == frame_size);
        h2_decode_fragment(drive, frame, encoded);
        assert(!drive.owner.requests[0].response_started);
        assert(session.window.send == 0);
        assert(drive.owner.streams.slots[0].window.send == 0);
        let payload_progress = h2_payload_received(frame) - max(0, prefix - 9);
        if drive.cancel && drive.completed == 1 {
            assert(drive.outcome.count == 1);
            assert(drive.outcome.cancelled);
            assert(!silly::h2_stream_current(drive.owner.streams, drive.key));
            assert(drive.owner.requests[0].informational.sent == FIRST_H2_BYTES);
            assert(drive.owner.requests[0].informational.scheduled == FIRST_H2_BYTES);
            assert(drive.owner.requests[0].informational.used == FIRST_H2_BYTES + SECOND_H2_BYTES);
            assert(!silly::h2_schedule_output(drive.owner, session));
            empty_socket(drive.reader);
            let projection = h2_drive_projection(drive);
            row(output, "h2-drain-cancel", str("{\"name\":\"advance_cancel\",\"args\":[",
                projection.generation, ",", payload_progress, "]}"), projection);
            return true;
        }
        assert(drive.outcome.count == 0);
        if drive.cancel {
            assert(drive.owner.requests[0].cancelled);
            assert(silly::h2_stream_current(drive.owner.streams, drive.key));
            assert(drive.owner.requests[0].informational.scheduled <= FIRST_H2_BYTES);
        }
        progress(output, "h2-interim-fragment", h2_drive_projection(drive), payload_progress);
    }
    return false;
}

fn h2_first_fragment(output: u8[>..]&, drive: H2Drive&, frame: u8[>..]&) {
    let session .= drive.owner.connections[0];
    h2_write(drive, 1);
    capture(drive.reader, frame, 1);
    drive.wire_total += 1;
    assert(drive.owner.requests[0].completion.wire_bytes == drive.wire_total);
    assert(session.offer.sent == 1);
    assert(drive.owner.requests[0].informational.sent == 0);
    assert(drive.outcome.count == 0);
    assert(!drive.owner.requests[0].response_started);
    progress(output, "h2-interim-fragment-header", h2_drive_projection(drive), 0);
    h2_write(drive, 0);
    empty_socket(drive.reader);
    assert(session.offer.sent == 1);
    assert(drive.owner.requests[0].completion.wire_bytes == drive.wire_total);
    progress(output, "h2-retry", h2_drive_projection(drive), 0);
    h2_write(drive, 9);
    capture(drive.reader, frame, 9);
    drive.wire_total += 9;
    assert(drive.owner.requests[0].informational.sent == 1);
    progress(output, "h2-interim-partial-payload", h2_drive_projection(drive), 1);
    if drive.cancel {
        var driver = silly::NoState {
        };
        fn observer(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
            return observed(drive.outcome, event);
        }
        silly::h2_complete_request(drive.owner, session, drive.key, driver, drive.hooks,
            silly::TransferOutcome.Cancelled,
            observer);
        assert(drive.owner.requests[0].cancelled);
        assert(drive.outcome.count == 0);
        assert(silly::h2_stream_current(drive.owner.streams, drive.key));
        assert(session.offer.sent == 10);
        assert(!silly::h2_offer_empty(session.offer));
        assert(drive.owner.requests[0].informational.scheduled < FIRST_H2_BYTES);
        assert(!silly::h2_slot_ready(drive.owner, session, drive.key.slot));
    }
}

fn h2_decode_fragment(drive: H2Drive&, frame: u8[:], encoded: u8[>..]&) {
    let flags = frame[4];
    assert(frame[0] == 0);
    assert(frame[1] == 0);
    assert(frame[2] == (frame.len - 9) as u8);
    assert(frame[5..9] == "\0\0\0\x01");
    assert((flags & 1) == 0);
    assert(frame[3] == (if encoded.len == 0 {
            1
        } else {
            9
        }));
    encoded.append(frame[9..]);
    if (flags & 4) != 0 {
        var decoded = hpack::HpackFields {
        };
        assert(hpack::decode(drive.decoder, encoded, decoded) == hpack::HpackResult.Ok);
        if drive.completed == 0 {
            assert(encoded.len == FIRST_H2_BYTES);
            assert(decoded.fields.len == 2);
            assert(field_is(decoded, 0, ":status", "103"));
            assert(field_is(decoded, 1, "link", "</one>"));
        } else {
            assert(encoded.len == SECOND_H2_BYTES);
            assert(decoded.fields.len == 1);
            assert(field_is(decoded, 0, ":status", "102"));
        }
        drive.completed += 1;
        encoded.clear();
    }
}

fn h2_final(output: u8[>..]&, drive: H2Drive&, encoded: u8[>..]&) {
    let session .= drive.owner.connections[0];
    if drive.enabled {
        assert(drive.completed == 2);
        assert(drive.owner.requests[0].informational.sent == FIRST_H2_BYTES + SECOND_H2_BYTES);
    } else {
        assert(drive.completed == 0);
        assert(drive.owner.requests[0].informational.sent == 0);
    }
    assert(silly::h2_schedule_output(drive.owner, session));
    assert(!session.offer.informational);
    var final_bytes: u8[>..] = [];
    h2_write(drive, 1);
    capture(drive.reader, final_bytes, 1);
    assert(drive.owner.requests[0].response_started);
    assert(drive.owner.requests[0].completion.status == 200);
    assert(drive.outcome.count == 0);
    progress(output, "h2-final-positive", h2_drive_projection(drive), 1, true);
    for _ in 16 {
        if drive.outcome.count != 0 {
            break;
        }
        assert(silly::h2_schedule_output(drive.owner, session));
        let remaining = session.offer.length - session.offer.sent;
        h2_write(drive, 1024);
        capture(drive.reader, final_bytes, remaining);
    }
    assert(drive.outcome.count == 1);
    assert(!drive.outcome.cancelled);
    h2_decode_final(drive, final_bytes, encoded);
    generation_action(output, "h2-delivered", h2_drive_projection(drive), "complete");
}

fn h2_decode_final(drive: H2Drive&, final_bytes: u8[:], encoded: u8[>..]&) {
    var at: i64 = 0;
    while at < final_bytes.len {
        let length = final_bytes[at + 2] as i64;
        assert(final_bytes[at + 5..at + 9] == "\0\0\0\x01");
        assert(final_bytes[at + 3] == (if at == 0 {
                1
            } else {
                9
            }));
        encoded.append(final_bytes[at + 9..at + 9 + length]);
        at += length + 9;
    }
    var final_fields = hpack::HpackFields {
    };
    assert(hpack::decode(drive.decoder, encoded, final_fields) == hpack::HpackResult.Ok);
    assert(field_is(final_fields, 0, ":status", "200"));
}

fn field_is(fields: hpack::HpackFields&, index: i64, name: u8[:], value: u8[:]) -> bool {
    let field = fields.fields[index];
    return fields.bytes[field.name_offset..field.name_offset + field.name_length] == name
        && fields.bytes[field.value_offset..field.value_offset + field.value_length] == value;
}

fn h2_payload_received(frame: u8[:]) -> i64 {
    if frame.len <= 9 {
        return 0;
    }
    return frame.len - 9;
}

fn h2_drive_projection(drive: H2Drive&) -> Projection {
    return h2_projection(drive.owner, drive.key, drive.completed, drive.outcome);
}

fn h2_projection(owner: silly::H2OwnerStorage&, key: silly::H2StreamKey, completed: i64,
    outcome: Outcome) -> Projection {
    let request .= owner.requests[key.slot];
    return Projection {
        generation: key.slot_generation as i64,
        target: request.informational,
        completed: completed,
        final_selected: request.completion.status,
        final_committed: request.response_started,
        committed_status: if request.response_started {
            request.completion.status
        } else {
            0
        },
        cancelled: outcome.cancelled,
        terminal: outcome.count > 0,
    };
}
