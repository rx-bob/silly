namespace proxy_protocol_loop_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

fn handle(ctx: Context&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

thread_fn run_loop_server(listener_fd: i32, wake_fd: i32, proxy_on: bool, timeout_ms: i64) {
    var options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "proxy-loop-fixture",
            ..
        },
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 0,
            output_bytes_max: 64 * 1024,
            ..
        },
        connections_max: 4,
        buffer_bytes_max: 32 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 4,
        handshake_timeout_ms: timeout_ms,
        handshakes_max: 4,
        poll_timeout_ms: 10,
        ..
    };
    silly::configure_listener(options, 0, silly::ListenerConfig {
            protocols: silly::ListenerProtocols.Http1,
            proxy_protocol: proxy_on,
            ..
        });
    let res = silly::run_server(options, silly_transport::Descriptor {
            fd: listener_fd
        },
        silly_transport::Descriptor {
            fd: wake_fd
        }, handle);
    assert(res.ok);
}

fn connect_loopback(port: i32) -> silly_transport::Descriptor {
    let conn = silly_transport::connect("127.0.0.1", port);
    var sock = conn.descriptor;
    if conn.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
        let _ = silly_transport::finish_connect(sock);
    }
    return sock;
}

fn send_all(sock: silly_transport::Descriptor, data: const u8[:]) {
    var sent: i64 = 0;
    while sent < data.len {
        let w = silly_transport::write_parts(sock, data[sent..], "");
        if w.status == silly_transport::IoStatus.Ready {
            sent += w.count;
            continue;
        }
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
    }
}

fn read_until_eof_or_data(sock: silly_transport::Descriptor, expect_eof_zero: bool) -> i64 {
    var total: i64 = 0;
    var buf: u8[1024] = [0; 1024];
    for attempt in 40 {
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let p = silly_transport::poll(fds, interests, events, 200);
        if p.status == silly_transport::IoStatus.Ready && p.count > 0 {
            let r = silly_transport::read(sock, buf);
            if r.status == silly_transport::IoStatus.Closed {
                return total;
            }
            if r.status == silly_transport::IoStatus.Ready {
                total += r.count;
                if !expect_eof_zero && total > 0 {
                    return total;
                }
            }
        }
    }
    return total;
}

fn test_enabled_listener() {
    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    let t = thread_spawn(run_loop_server, listener.descriptor.fd, wake.reader.fd, true, 150);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    var s1 = connect_loopback(port);
    send_all(s1, "PROXY TCP4 192.0.2.55 127.0.0.1 12345 80\r\n");
    send_all(s1, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(read_until_eof_or_data(s1, false) > 0);
    let _ = silly_transport::close(s1);

    var s2 = connect_loopback(port);
    send_all(s2, "PROXY TCP4 192.0.2.56 ");
    var fds: i32[1] = [s2.fd];
    var interests: i32[1] = [0];
    var events: i32[1] = [0];
    let _ = silly_transport::poll(fds, interests, events, 20);
    send_all(s2, "127.0.0.1 12346 80\r\n");
    send_all(s2, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(read_until_eof_or_data(s2, false) > 0);
    let _ = silly_transport::close(s2);

    var s3 = connect_loopback(port);
    send_all(s3, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert(read_until_eof_or_data(s3, true) == 0);
    let _ = silly_transport::close(s3);

    var s4 = connect_loopback(port);
    send_all(s4, "PROXY TCP4 192.0.2.");
    assert(read_until_eof_or_data(s4, true) == 0);
    let _ = silly_transport::close(s4);

    let _ = silly_transport::notify(wake.writer);
    assert(thread_wait(t));
    let _ = silly_transport::close(wake.writer);
}

fn test_disabled_listener() {
    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    let t = thread_spawn(run_loop_server, listener.descriptor.fd, wake.reader.fd, false, 1000);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    var s1 = connect_loopback(port);
    send_all(s1, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(read_until_eof_or_data(s1, false) > 0);
    let _ = silly_transport::close(s1);

    var s2 = connect_loopback(port);
    send_all(s2, "PROXY TCP4 192.0.2.55 127.0.0.1 12345 80\r\n");
    var buf: u8[256] = [0; 256];
    var fds: i32[1] = [s2.fd];
    var interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let _ = silly_transport::poll(fds, interests, events, 500);
    let r = silly_transport::read(s2, buf);
    assert(r.status == silly_transport::IoStatus.Ready);
    assert(r.count > 0);
    let _ = silly_transport::close(s2);

    let _ = silly_transport::notify(wake.writer);
    assert(thread_wait(t));
    let _ = silly_transport::close(wake.writer);
}

fn::main() {
    proxy_protocol_loop_test::test_disabled_listener();
    proxy_protocol_loop_test::test_enabled_listener();
    print("proxy_protocol loop_test passed");
}
