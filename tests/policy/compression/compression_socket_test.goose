import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import std;

import .compression_h2_socket_test;
import .compression_socket_support;
import test_helpers.web.body_socket_fixture;

fn test_h1_streaming_compression() {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port_res = silly_transport::local_port(listener.descriptor);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    let port = port_res.count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let owner = thread_spawn(server_thread, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    var s1 = body_socket::connect(port);
    let req1 = str("GET /stream HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s1, req1);
    let resp1 = read_until_closed(s1, 1024);
    let _ = silly_transport::close(s1);
    assert(find_bytes(resp1, "Content-Encoding: gzip\r\n") >= 0);
    assert(find_bytes(resp1, "Transfer-Encoding: chunked\r\n") >= 0);
    assert(find_bytes(resp1, "Vary: Accept-Encoding\r\n") >= 0);
    assert(silly::compress_active_slots() == 0);

    var s2 = body_socket::connect(port);
    let req2 = str("GET /slow HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: zstd\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s2, req2);
    let resp2 = read_until_closed(s2, 64);
    let _ = silly_transport::close(s2);
    assert(find_bytes(resp2, "Content-Encoding: zstd\r\n") >= 0);
    assert(silly::compress_active_slots() == 0);

    var s3 = body_socket::connect(port);
    let req3 = str("GET /slow HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: br\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s3, req3);
    read_prefix_then_close(s3, 128);
    sleep_ms(50);
    assert(silly::compress_active_slots() == 0);

    var s4 = body_socket::connect(port);
    let req4 = str("GET /bypass HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s4, req4);
    let resp4 = read_until_closed(s4, 1024);
    let _ = silly_transport::close(s4);
    assert(find_bytes(resp4, "Content-Encoding: gzip\r\n") >= 0);
    assert(silly::compress_active_slots() == 0);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn buffered_handle(ctx: silly::Context<App, silly::NoStream> & , route: Route) {
    if route.kind == 0 {
        var body: u8[>..] = [];
        for i in 256 {
            body.push(('a' + (i % 26)) as u8);
        }
        ctx.text(200, body);
        assert(silly::add_header(ctx.response, "ETag", "\"v1\"") == silly::ResponseError.None);
        assert(silly::add_header(ctx.response, "Vary", "Origin") == silly::ResponseError.None);
        return;
    }
    if route.kind == 1 {
        ctx.text(200, "too-short-body!!");
        return;
    }
    if route.kind == 2 {
        var body: u8[>..] = [];
        for i in 256 {
            body.push((i & 255) as u8);
        }
        assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
        assert(silly::add_header(ctx.response, "Content-Type", "image/png") == silly::ResponseError.None);
        assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
        assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
        return;
    }
    var body: u8[>..] = [];
    for i in 256 {
        body.push(('x' + (i % 3)) as u8);
    }
    ctx.text(200, body);
    assert(silly::add_header(ctx.response, "Cache-Control", "no-transform") == silly::ResponseError.None);
}

thread_fn buffered_server_thread(listener_fd: i32, wake_fd: i32) {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
            ..
        },
        ..
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var comp = silly::compression_on();
    comp.min_size = 64;
    router.compress(comp);
    router.get("/big", Route {
        kind: 0,
    });
    router.get("/small", Route {
        kind: 1,
    });
    router.get("/image", Route {
        kind: 2,
    });
    router.get("/no-transform", Route {
        kind: 3,
    });
    var plan = silly::prepare(router);
    var app = App {
    };
    let _ = silly::run_prepared_server<Route, App>(
        options,
        silly_transport::Descriptor {
            fd: listener_fd,
        },
        silly_transport::Descriptor {
            fd: wake_fd,
        },
        plan,
        app,
        buffered_handle);
}

fn test_h1_buffered_codecs(port: i32) {
    var s1 = body_socket::connect(port);
    let r1_req = str("GET /big HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: br, zstd, gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s1, r1_req);
    let r1 = read_until_closed(s1, 1024);
    let _ = silly_transport::close(s1);
    assert(find_bytes(r1, "Content-Encoding: br\r\n") >= 0);
    assert(find_bytes(r1, "ETag: W/\"v1\"\r\n") >= 0);
    assert(find_bytes(r1, "Vary: Origin, Accept-Encoding\r\n") >= 0);

    var s2 = body_socket::connect(port);
    let r2_req = str("GET /big HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: zstd, gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s2, r2_req);
    let r2 = read_until_closed(s2, 1024);
    let _ = silly_transport::close(s2);
    assert(find_bytes(r2, "Content-Encoding: zstd\r\n") >= 0);
    assert(find_bytes(r2, "ETag: W/\"v1\"\r\n") >= 0);
    assert(find_bytes(r2, "Vary: Origin, Accept-Encoding\r\n") >= 0);

    var s3 = body_socket::connect(port);
    let r3_req = str("GET /big HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s3, r3_req);
    let r3 = read_until_closed(s3, 1024);
    let _ = silly_transport::close(s3);
    assert(find_bytes(r3, "Content-Encoding: gzip\r\n") >= 0);
    assert(find_bytes(r3, "ETag: W/\"v1\"\r\n") >= 0);
    assert(find_bytes(r3, "Vary: Origin, Accept-Encoding\r\n") >= 0);
}

fn test_h1_buffered_skips(port: i32) {
    var s4 = body_socket::connect(port);
    body_socket::send_bytes(s4, "GET /big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let r4 = read_until_closed(s4, 1024);
    let _ = silly_transport::close(s4);
    assert(find_bytes(r4, "Content-Encoding:") < 0);
    assert(find_bytes(r4, "ETag: \"v1\"\r\n") >= 0);
    assert(find_bytes(r4, "Vary: Origin\r\n") >= 0);

    var s5 = body_socket::connect(port);
    let r5_req = str("GET /small HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s5, r5_req);
    let r5 = read_until_closed(s5, 1024);
    let _ = silly_transport::close(s5);
    assert(find_bytes(r5, "Content-Encoding:") < 0);
    assert(find_bytes(r5, "too-short-body!!") >= 0);

    var s6 = body_socket::connect(port);
    let r6_req = str("GET /image HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s6, r6_req);
    let r6 = read_until_closed(s6, 1024);
    let _ = silly_transport::close(s6);
    assert(find_bytes(r6, "Content-Encoding:") < 0);

    var s7 = body_socket::connect(port);
    let r7_req = str("GET /no-transform HTTP/1.1\r\nHost: localhost\r\n",
        "Accept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    body_socket::send_bytes(s7, r7_req);
    let r7 = read_until_closed(s7, 1024);
    let _ = silly_transport::close(s7);
    assert(find_bytes(r7, "Content-Encoding:") < 0);
}

fn test_h1_buffered_compression() {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port_res = silly_transport::local_port(listener.descriptor);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    let port = port_res.count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let owner = thread_spawn(buffered_server_thread, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    test_h1_buffered_codecs(port);
    test_h1_buffered_skips(port);

    assert(silly::compress_active_slots() == 0);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn main() {
    test_h1_buffered_compression();
    test_h1_streaming_compression();
    test_h2_streaming_compression();
    test_h2_deferred_compression();
}
