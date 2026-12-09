namespace response_identity_failure_test;

import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import std;

import test_helpers.web.body_socket_fixture;

fn handle(ctx: silly::BufferedContext&) {
    ctx.respond_text(200, "not published");
}

thread_fn server(listener: i32, wake: i32) {
    var identity = silly::ResponseIdentityOptions {
    };
    identity.name.resize(identity.name.cap, 'x');
    let options = silly::ServerOptions {
        response_identity: identity,
        limits: silly::Limits {
            head_bytes_max: 512,
            body_bytes_max: 32,
            output_bytes_max: 128,
            ..
        },
        connections_max: 1,
        response_head_bytes_max: 128,
        buffer_bytes_max: 65536,
        accepts_per_turn: 1,
        poll_timeout_ms: 10,
        ..
    };
    assert(silly::run_server(options, silly_transport::Descriptor {
            fd: listener
        },
        silly_transport::Descriptor {
            fd: wake
        }, handle).ok);
}

fn run() {
    let listener = silly_transport::listen("127.0.0.1", 0, 1);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let worker = thread_spawn(server, listener.descriptor.fd, wake.reader.fd);
    let socket = body_socket::connect(port.count as i32);
    defer silly_transport::close(socket);
    body_socket::send_bytes(socket, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let wire = body_socket::receive_closed(socket);
    assert(wire == "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(worker));
    assert(silly_transport::close(wake.writer).status == silly_transport::IoStatus.Ready);
    print("oversized configured identity produced one bounded minimal final");
}

fn::main() {
    response_identity_failure_test::run();
}
