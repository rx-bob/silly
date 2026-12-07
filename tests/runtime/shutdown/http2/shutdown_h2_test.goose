namespace shutdown_h2_test;

import examples from "../../../../examples";
import hpack from "../../../../src/http2/hpack";
import quill from "../../../../vendors/quill";
import shutdown_socket from "../../shutdown_socket";
import silly from "../../../..";
import test_helpers from "../../../support/shared";

import std;

import examples.promptnook_contract.adapters;
import examples.promptnook_contract.native_bindings;
import test_helpers.web.body_socket_fixture;
import test_helpers.web.native_control;

fn send_request(socket: silly_transport::Descriptor) {
    body_socket::send_bytes(socket, http2_wire::HTTP2_PREFACE);
    body_socket::send_bytes(socket, "\x00\x00\x00\x04\x00\x00\x00\x00\x00");
    var fields = hpack::HpackFields {
    };
    assert(silly::h2_add_response_field(fields, ":method", "GET"));
    assert(silly::h2_add_response_field(fields, ":scheme", "http"));
    assert(silly::h2_add_response_field(fields, ":path", "/blocking"));
    assert(silly::h2_add_response_field(fields, ":authority", "localhost"));
    var encoded: u8[..32768] = [];
    assert(hpack::encode(fields, encoded, -1) == hpack::HpackResult.Ok);
    var header: u8[9] = [0; 9];
    assert(http2_wire::encode_frame_header_bytes(header, http2_wire::FrameHeader {
            payload_bytes: encoded.len,
            kind: 1,
            flags: 5,
            stream_id: 1
        }) == http2_wire::FrameError.None);
    body_socket::send_bytes(socket, header);
    body_socket::send_bytes(socket, encoded);
}

fn read_exact(socket: silly_transport::Descriptor, bytes: u8[:], deadline: i64) {
    var offset = 0;
    while offset < bytes.len && body_socket::now() < deadline {
        let read = silly_transport::read(socket, bytes[offset..]);
        if read.status == silly_transport::IoStatus.Ready {
            assert(read.count > 0);
            offset += read.count;
        } else if read.status == silly_transport::IoStatus.WouldBlock {
            body_socket::ready(socket, silly_transport::READ, deadline);
        } else {
            assert(read.status == silly_transport::IoStatus.Interrupted);
        }
    }
    assert(offset == bytes.len);
}

fn receive_kind(socket: silly_transport::Descriptor, kind: u8) -> u8[>..] {
    let deadline = body_socket::now() + 5000;
    for attempt in 32 {
        var wire_head: u8[9] = [0; 9];
        read_exact(socket, wire_head, deadline);
        let parsed = http2_wire::parse_frame_header(wire_head, http2_wire::DEFAULT_MAX_FRAME_BYTES);
        assert(parsed.error == http2_wire::FrameError.None);
        var payload: u8[>..] = [];
        payload.resize(parsed.header.payload_bytes, 0);
        read_exact(socket, payload, deadline);
        if parsed.header.kind == kind {
            return payload;
        }
    }
    abort("expected ordinary HTTP/2 frame");
}

fn held_lane() {
    var running = shutdown_socket::start(2, silly::ServerLog.Configured, silly::ErrorLog.Inherit, true);
    assert(native_control::native_test_arm(1) == 0);
    var client = body_socket::connect(running.port);
    send_request(client);
    assert(native_control::native_test_wait(10000) == 0);
    assert(silly_transport::notify(running.wake).status == silly_transport::IoStatus.Ready);
    let initial = receive_kind(client, 7);
    assert(http2_wire::settings_u32(initial[..4]) == 0x7fffffff);
    shutdown_socket::resource_open(running.foreign);
    assert(native_control::native_test_release() == 0);
    let response = receive_kind(client, 0);
    assert(response == "listener:0:377");
    let final = receive_kind(client, 7);
    assert(http2_wire::settings_u32(final[..4]) == 1);
    silly_transport::close(client);
    let returned = shutdown_socket::returned(running);
    assert(returned.ok);
    assert(returned.drain == silly::DrainStatus.Complete);
    finish(running);
}

fn forced_lane() {
    var running = shutdown_socket::start(0, silly::ServerLog.Configured, silly::ErrorLog.Inherit, true);
    assert(native_control::native_test_arm(1) == 0);
    var client = body_socket::connect(running.port);
    send_request(client);
    assert(native_control::native_test_wait(10000) == 0);
    assert(silly_transport::notify(running.wake).status == silly_transport::IoStatus.Ready);
    let returned = shutdown_socket::returned(running);
    assert(returned.drain == silly::DrainStatus.Incomplete);
    var pending = returned.pending;
    let ignored = body_socket::receive_closed(client);
    silly_transport::close(client);
    shutdown_socket::resource_open(running.foreign);
    assert(native_control::native_test_release() == 0);
    let done = silly::resume_shutdown(pending, 10000);
    assert(done.ok);
    assert(done.drain == silly::DrainStatus.Complete);
    finish(running);
}

fn finish(running: shutdown_socket::Running&) {
    shutdown_socket::stopped();
    shutdown_socket::close_peer(running.foreign);
    let began, present = qpoll<shutdown_socket::Began>();
    assert(present);
    let duplicate, repeated = qpoll<shutdown_socket::Began>();
    assert(!repeated);
    silly_transport::close(running.wake);
}

fn::main() {
    shutdown_h2_test::held_lane();
    shutdown_h2_test::forced_lane();
    print("HTTP/2 held lane completes during graceful drain and force resumes");
}
