// Two host scopes both declare GET /health and return different bodies through the normal server.
namespace route_host_server_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

let DEADLINE_MS = 10000;

type Context = silly::Context<silly::NoState, silly::NoStream>;
enum Route {
    RootHealth,
    ApiHealth,
    WebHealth,
    ApiUpload,
}
struct Stopped {
    ok: bool,
}

fn define(router: silly::Router<Route>&) {
    router.get("/health", Route.RootHealth);
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            automatic_options: true,
        };
        api.get("/health", Route.ApiHealth);
        api.post("/upload", Route.ApiUpload, silly::RouteOptions {
                body_bytes_max: 4,
                ..
            });
    };
    router.host("web") {
        web =>
        web.alias("web.silly.test");
        web.get("/health", Route.WebHealth);
    };
}

fn handle(ctx: Context&, route: Route) {
    let text = match route {
        RootHealth => {
            "root-ok"
        },
        ApiHealth => {
            "api-ok"
        },
        WebHealth => {
            "web-ok"
        },
        ApiUpload => {
            "uploaded"
        },
    };
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, text) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

thread_fn serve(listener: i32, wake: i32) {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let options = silly::ServerOptions {
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 64,
            output_bytes_max: 32,
            ..
        },
        connections_max: 4,
        response_head_bytes_max: 256,
        buffer_bytes_max: 256 * 1024,
        work_bytes_per_turn: 16,
        accepts_per_turn: 4,
        poll_timeout_ms: 10,
        ..
    };
    let result = silly::run_prepared_server(options,
        silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        }, plan, handle);
    assert(qput(Stopped {
            ok: result.ok,
        }));
}

fn now() -> i64 {
    let result = silly_transport::monotonic_ms();
    assert(result.status == silly_transport::IoStatus.Ready);
    return result.count;
}

fn ready(socket: silly_transport::Descriptor, interest: i32, deadline: i64) {
    let fds: i32[1] = [socket.fd];
    let interests: i32[1] = [interest];
    var events: i32[1] = [0];
    while now() < deadline {
        let result = silly_transport::poll(fds, interests, events, 10);
        assert(result.status == silly_transport::IoStatus.Ready
            || result.status == silly_transport::IoStatus.Interrupted);
        if result.status == silly_transport::IoStatus.Ready && events[0] != 0 {
            return;
        }
    }
    abort("host server integration readiness timed out");
}

fn connect(port: i32) -> silly_transport::Descriptor {
    let result = silly_transport::connect("127.0.0.1", port);
    assert(result.status == silly_transport::IoStatus.Ready
        || result.status == silly_transport::IoStatus.WouldBlock);
    if result.status == silly_transport::IoStatus.WouldBlock {
        ready(result.descriptor, silly_transport::WRITE, now() + DEADLINE_MS);
        assert(silly_transport::finish_connect(result.descriptor).status == silly_transport::IoStatus.Ready);
    }
    return result.descriptor;
}

fn send_bytes(socket: silly_transport::Descriptor, bytes: u8[:]) {
    let deadline = now() + DEADLINE_MS;
    var offset = 0;
    while offset < bytes.len {
        assert(now() < deadline);
        let result = silly_transport::write_parts(socket, bytes[offset..], "");
        match result.status {
            Ready => {
                assert(result.count > 0);
                offset += result.count;
            },
            WouldBlock => {
                ready(socket, silly_transport::WRITE, deadline);
            },
            Interrupted => {
            },
            _ => {
                assert(false);
            },
        }
    }
}

fn receive_closed(socket: silly_transport::Descriptor) -> u8[>..] {
    var output: u8[>..] = [];
    var bytes: u8[1024] = [0; 1024];
    let deadline = now() + DEADLINE_MS;
    while now() < deadline {
        let result = silly_transport::read(socket, bytes);
        match result.status {
            Ready => {
                assert(result.count <= 4096 - output.len);
                output.append(bytes[..result.count]);
            },
            Closed => {
                return output;
            },
            WouldBlock => {
                ready(socket, silly_transport::READ, deadline);
            },
            Interrupted => {
            },
            _ => {
                assert(false);
            },
        }
    }
    abort("host server integration response timed out");
}

struct ExpectedReply {
    status: i32,
    body: const u8[:],
    allow: const u8[:],
}

fn request(port: i32, method: u8[:], target: u8[:], host: u8[:], expected: ExpectedReply) {
    var client = connect(port);
    send_bytes(client, str(method, " ", target, " HTTP/1.1\r\nHost: ", host, "\r\nConnection: close\r\n\r\n"));
    let response = receive_closed(client);
    assert(starts_with(response, str("HTTP/1.1 ", expected.status, " ")));
    let separator = find(response, "\r\n\r\n");
    assert(separator >= 0);
    assert(response[separator + 4..] == expected.body);
    if expected.allow.len > 0 {
        assert(find(response, str("Allow: ", expected.allow, "\r\n")) >= 0);
    }
    silly_transport::close(client);
}

fn receive_until(socket: silly_transport::Descriptor, needle: u8[:]) -> u8[>..] {
    var output: u8[>..] = [];
    var bytes: u8[1024] = [0; 1024];
    let deadline = now() + DEADLINE_MS;
    while now() < deadline {
        let result = silly_transport::read(socket, bytes);
        match result.status {
            Ready => {
                assert(result.count <= 4096 - output.len);
                output.append(bytes[..result.count]);
                if find(output, needle) >= 0 {
                    return output;
                }
            },
            Closed => {
                return output;
            },
            WouldBlock => {
                ready(socket, silly_transport::READ, deadline);
            },
            Interrupted => {
            },
            _ => {
                assert(false);
            },
        }
    }
    abort("host server integration response needle timed out");
}

fn raw_request(port: i32, raw: u8[:], prefix: u8[:]) {
    var client = connect(port);
    send_bytes(client, raw);
    let response = receive_closed(client);
    assert(starts_with(response, prefix));
    silly_transport::close(client);
}

fn expect_continue_upload(port: i32) {
    var client = connect(port);
    send_bytes(client,
        "POST /upload HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n");
    let interim = receive_until(client, "\r\n\r\n");
    assert(starts_with(interim, "HTTP/1.1 100 Continue\r\n\r\n"));
    send_bytes(client, "abcd");
    let final_resp = receive_closed(client);
    assert(starts_with(final_resp, "HTTP/1.1 200 "));
    let separator = find(final_resp, "\r\n\r\n");
    assert(separator >= 0);
    assert(final_resp[separator + 4..] == "uploaded");
    silly_transport::close(client);
}

fn keep_alive_host_switch(port: i32) {
    var client = connect(port);
    send_bytes(client, "GET /health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n");
    let r1 = receive_until(client, "api-ok");
    assert(starts_with(r1, "HTTP/1.1 200 "));
    send_bytes(client, "GET /health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n");
    let r2 = receive_until(client, "web-ok");
    assert(starts_with(r2, "HTTP/1.1 200 "));
    send_bytes(client,
        "GET http://api.silly.test/health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n");
    let r3 = receive_closed(client);
    assert(starts_with(r3, "HTTP/1.1 200 "));
    let sep = find(r3, "\r\n\r\n");
    assert(sep >= 0);
    assert(r3[sep + 4..] == "api-ok");
    silly_transport::close(client);
}

fn verify_early_rejections(p: i32) {
    // HTTP/1.1 invalid/missing/duplicate Host -> 400.
    raw_request(p, "GET /health HTTP/1.1\r\nConnection: close\r\n\r\n", "HTTP/1.1 400 ");
    raw_request(p, "GET /health HTTP/1.1\r\nHost: api.silly.test\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 400 ");
    raw_request(p, "GET /health HTTP/1.1\r\nHost: bad host\r\nConnection: close\r\n\r\n", "HTTP/1.1 400 ");
    // HTTP/1.0 missing Host with no default -> 400.
    raw_request(p, "GET /health HTTP/1.0\r\n\r\n", "HTTP/1.0 400 ");
    // Expect: 100-continue with unknown host -> 421 Misdirected Request, no 100 Continue.
    raw_request(p,
        str("POST /upload HTTP/1.1\r\nHost: unknown.silly.test\r\nContent-Length: 2\r\n",
        "Expect: 100-continue\r\nConnection: close\r\n\r\n"),
        "HTTP/1.1 421 Misdirected Request\r\n");
    // Expect: 100-continue with matched host and missing route -> 404, no 100 Continue.
    raw_request(p,
        str("POST /missing HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 2\r\n",
        "Expect: 100-continue\r\nConnection: close\r\n\r\n"),
        "HTTP/1.1 404 Not Found\r\n");
    // Expect: 100-continue exceeding per-scope route body_bytes_max (4) -> 413, no 100 Continue.
    raw_request(p,
        str("POST /upload HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 8\r\n",
        "Expect: 100-continue\r\nConnection: close\r\n\r\n"),
        "HTTP/1.1 413 Content Too Large\r\n");
}

fn run() {
    qlimit<Stopped>(1);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let worker = thread_spawn(serve, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let p = port.count as i32;
    request(p, "GET", "/health", "api.silly.test", ExpectedReply {
            status: 200,
            body: "api-ok",
            allow: ""
        });
    request(p, "GET", "/health", "web.silly.test", ExpectedReply {
            status: 200,
            body: "web-ok",
            allow: ""
        });
    request(p, "GET", "/health", "unknown.silly.test", ExpectedReply {
            status: 421,
            body: "",
            allow: ""
        });
    request(p, "GET", "http://api.silly.test/health", "web.silly.test", ExpectedReply {
            status: 200,
            body: "api-ok",
            allow: ""
        });
    request(p, "POST", "/health", "api.silly.test", ExpectedReply {
            status: 405,
            body: "",
            allow: "GET, OPTIONS"
        });
    request(p, "POST", "/health", "web.silly.test", ExpectedReply {
            status: 404,
            body: "",
            allow: ""
        });
    verify_early_rejections(p);
    // Expect: 100-continue within route body_bytes_max -> 100 Continue then 200.
    expect_continue_upload(p);
    // Keep-alive connection resets host selection on each request.
    keep_alive_host_switch(p);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, present = qget<Stopped>(DEADLINE_MS);
    assert(present);
    assert(stopped.ok);
    assert(thread_wait(worker));
    silly_transport::close(wake.writer);
    print("exact-host buffered server dispatch passed");
}

fn::main() {
    route_host_server_test::run();
}
