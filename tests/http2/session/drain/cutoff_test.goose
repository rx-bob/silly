namespace h2_cutoff_test;

import hpack from "../../../../src/http2/hpack";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

fn request_fields() -> hpack::HpackFields {
    var fields = hpack::HpackFields {
    };
    assert(silly::h2_add_response_field(fields, ":method", "GET"));
    assert(silly::h2_add_response_field(fields, ":scheme", "http"));
    assert(silly::h2_add_response_field(fields, ":path", "/healthz"));
    assert(silly::h2_add_response_field(fields, ":authority", "localhost"));
    return fields;
}

fn handle(unused: silly::NoState&, ctx: silly::BufferedContext&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn incoming(kind: u8, flags: u8, id: i64, payload: u8[:]) -> http2_wire::FrameView {
    return http2_wire::FrameView {
        header: http2_wire::FrameHeader {
            payload_bytes: payload.len,
            kind: kind,
            flags: flags,
            stream_id: id
        },
        payload: payload
    };
}

fn refused_header(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&,
    connection: silly::Connection&, turn: silly::H2Turn&, driver: silly::NoState&) {
    let fields = request_fields();
    var encoded: u8[..32768] = [];
    assert(hpack::encode(fields, encoded, -1) == hpack::HpackResult.Ok);
    // Keep the peer's ordinary dynamic table and append one indexed metadata field.
    var encoded_fields: u8[..32768] = [];
    encoded_fields.append(encoded[1..]);
    assert(hpack::write_integer(encoded_fields, 0, 6, 64) == hpack::HpackResult.Ok);
    assert(hpack::write_string(encoded_fields, "x-note") == hpack::HpackResult.Ok);
    assert(hpack::write_string(encoded_fields, "hello") == hpack::HpackResult.Ok);
    silly::h2_handle_frame(owner, session, connection, incoming(1, 4, 3, encoded_fields),
        turn, driver, handle, silly::default_response_error, silly::no_server_observer);
    assert(!session.failed);
    assert(session.streams.highest == 3);
    assert(session.acted_stream_id == 1);
    assert(owner.streams.active == 1);
    assert(session.hpack.entry_count == 1);
    assert(turn.dispatched == 0);
}

fn boundary_case(owner: silly::H2OwnerStorage&) {
    var connection = silly::Connection {
        h2_active: true,
        generation: 1,
        slot: 0,
        ..
    };
    var session = silly::H2ConnectionState {
        generation: 1,
        peer_settings: true,
        ..
    };
    var hooks = silly::HookState {
    };
    var turn = silly::H2Turn {
        options: silly::ServerOptions {
        },
        hooks: hooks,
        ..
    };
    var driver = silly::NoState {
    };
    let fields = request_fields();
    let decoded = silly::H2DecodedBlock {
        id: 1,
        ended: false,
        fields: fields
    };
    silly::h2_open_request(owner, session, connection, decoded, turn, driver, handle,
        silly::default_response_error, silly::no_server_observer);
    assert(owner.streams.active == 1);
    assert(turn.dispatched == 0);
    session.drain_phase = silly::H2DrainPhase.AnnouncementWait;
    session.drain_announcement_ms = 10;
    silly::h2_drain_tick(session, 1010);
    assert(session.drain_cutoff == 1);
    refused_header(owner, session, connection, turn, driver);
    silly::h2_handle_frame(owner, session, connection, incoming(0, 1, 3, "x"),
        turn, driver, handle, silly::default_response_error, silly::no_server_observer);
    assert(session.window.receive == silly::H2_INITIAL_CREDIT - 1);
    assert(session.window.grant_pending == 1);
    var trailer: u8[..32768] = [];
    assert(hpack::write_integer(trailer, hpack::STATIC_TABLE.len + 1, 7, 128) == hpack::HpackResult.Ok);
    silly::h2_handle_frame(owner, session, connection, incoming(1, 5, 1, trailer),
        turn, driver, handle, silly::default_response_error, silly::no_server_observer);
    assert(!session.failed);
    assert(turn.dispatched == 1);
    let key = silly::h2_stream_find(owner.streams, 0, 1, 1);
    assert(key.slot >= 0);
    assert(owner.requests[key.slot].response_ready);
}

fn::main() {
    var requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
        }; 2];
    var slots: silly::H2StreamSlot[2] = [silly::H2StreamSlot {
        }; 2];
    var input: u8[128] = [0; 128];
    var output: u8[128] = [0; 128];
    var owner = silly::H2OwnerStorage {
        requests: requests,
        request_payload: input,
        response_payload: output,
        ..
    };
    silly::h2_stream_owner_init(owner.streams, slots);
    h2_cutoff_test::boundary_case(owner);
}
