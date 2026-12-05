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
            body_bytes_max: 0,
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
            status: 200,
            body: "root-ok",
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
