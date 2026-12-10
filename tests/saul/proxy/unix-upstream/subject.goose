namespace unix_upstream_subject;

import client from "../../../../packages/client";

import os;
import std;

import client.backend_pool;
import client.proxy_target;
import client.request;
import client.response;
import client.transport;
import client.types;

extern fn silly_unix_test_server_start(path: const u8[:], tag: const u8[:]) -> i64;

extern fn silly_unix_test_server_accepts(handle: i64) -> i64;

extern fn silly_unix_test_server_requests(handle: i64) -> i64;

extern fn silly_unix_test_server_stop(handle: i64);

extern fn unix_test_pid() -> i32 = "getpid";

struct ModelState {
    accepted: bool = false,
    is_unix: bool = false,
    https: bool = false,
    socket_id: i64 = 0,
    authority_id: i64 = 0,
    path_id: i64 = 0,
    active_socket: i64 = 0,
    reused: bool = false,
}

fn emit_state(output: u8[>..]&, label: u8[:], action: u8[:], state: ModelState) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"accepted\":",
        state.accepted, ",\"is_unix\":", state.is_unix, ",\"https\":", state.https,
        ",\"socket_id\":", state.socket_id, ",\"authority_id\":", state.authority_id,
        ",\"path_id\":", state.path_id, ",\"active_socket\":", state.active_socket,
        ",\"reused\":", state.reused, "}}\n");
}

fn await_body(req: silly_client::ClientRequest&) -> u8[>..] {
    defer {
        let _ = silly_client::release(req);
    }
    var attempts: i64 = 0;
    while attempts < 500 {
        let snap = silly_client::snapshot(req);
        if snap.status == silly_client::ClientStatus.Complete {
            assert(snap.ok);
            assert(snap.status_code == 200);
            var buf: u8[256] = [0; 256];
            var out: u8[>..] = [];
            while true {
                let chunk = silly_client::read(req, buf);
                if chunk.count > 0 {
                    out.append(buf[..chunk.count]);
                } else {
                    break;
                }
            }
            return out;
        }
        sleep_ms(5);
        attempts += 1;
    }
    assert(false);
    return [];
}

fn trace_parse_and_compose(output: u8[>..]&, url_a: u8[:]) {
    let parsed_a = silly_client::parse_unix_backend_url(url_a);
    let ok_a = silly_client::valid_backend_url(url_a);
    assert(parsed_a.ok);
    assert(parsed_a.unix);
    assert(ok_a);
    emit_state(output, "parse-unix", "{\"name\":\"parse\",\"args\":[true,true,false,1,1,1]}",
        ModelState {
            accepted: true,
            is_unix: true,
            https: false,
            socket_id: 1,
            authority_id: 1,
            path_id: 1,
            active_socket: 0,
            reused: false,
        });

    var composed: u8[>..] = [];
    assert(silly_client::proxy_target(composed, url_a, "/v1/items", "q=1")
        == silly_client::ClientError.None);
    assert(composed == str(url_a, "/v1/items?q=1"));
    emit_state(output, "compose-unix", "{\"name\":\"compose\",\"args\":[2,2]}", ModelState {
            accepted: true,
            is_unix: true,
            https: false,
            socket_id: 1,
            authority_id: 2,
            path_id: 2,
            active_socket: 0,
            reused: false,
        });
}

fn trace_connects_a(output: u8[>..]&, c: silly_client::Client, url_a: u8[:], srv_a: i64) -> i64 {
    let pool_a_res = silly_client::register_backend_pool(c, "pool-a", [silly_client::Backend {
            url: url_a,
        }]);
    assert(pool_a_res.ok);

    var req1 = silly_client::submit_proxy_request(c, "/v1/items?q=1",
        silly_client::RequestOptions {
            ..
        }, false, 2000, pool_a_res.pool.id);
    assert(req1.ok);
    let body1 = await_body(req1.request);
    assert(body1 == "A|localhost|/api/v1/items?q=1");
    assert(silly_unix_test_server_accepts(srv_a) == 1);
    emit_state(output, "connect-a-fresh", "{\"name\":\"connect\",\"args\":[1,0]}", ModelState {
            accepted: true,
            is_unix: true,
            https: false,
            socket_id: 1,
            authority_id: 2,
            path_id: 2,
            active_socket: 1,
            reused: false,
        });

    var req2 = silly_client::submit_proxy_request(c, "/v1/items?q=1",
        silly_client::RequestOptions {
            ..
        }, false, 2000, pool_a_res.pool.id);
    assert(req2.ok);
    let body2 = await_body(req2.request);
    assert(body2 == "A|localhost|/api/v1/items?q=1");
    assert(silly_unix_test_server_accepts(srv_a) == 1);
    assert(silly_unix_test_server_requests(srv_a) == 2);
    emit_state(output, "connect-a-reuse", "{\"name\":\"connect\",\"args\":[1,1]}", ModelState {
            accepted: true,
            is_unix: true,
            https: false,
            socket_id: 1,
            authority_id: 2,
            path_id: 2,
            active_socket: 1,
            reused: true,
        });
    return pool_a_res.pool.id;
}

fn trace_connects_b(output: u8[>..]&, c: silly_client::Client, url_b: u8[:], srv_b: i64) {
    let pool_b_res = silly_client::register_backend_pool(c, "pool-b", [silly_client::Backend {
            url: url_b,
        }]);
    assert(pool_b_res.ok);

    let parsed_b = silly_client::parse_unix_backend_url(url_b);
    assert(parsed_b.ok);
    assert(parsed_b.unix);
    assert(silly_client::valid_backend_url(url_b));
    emit_state(output, "parse-b", "{\"name\":\"parse\",\"args\":[true,true,false,2,1,1]}",
        ModelState {
            accepted: true,
            is_unix: true,
            https: false,
            socket_id: 2,
            authority_id: 1,
            path_id: 1,
            active_socket: 0,
            reused: false,
        });

    var req3 = silly_client::submit_proxy_request(c, "/v1/items?q=1",
        silly_client::RequestOptions {
            ..
        }, false, 2000, pool_b_res.pool.id);
    assert(req3.ok);
    let body3 = await_body(req3.request);
    assert(body3 == "B|localhost|/api/v1/items?q=1");
    assert(silly_unix_test_server_accepts(srv_b) == 1);
    emit_state(output, "connect-b-distinct", "{\"name\":\"connect\",\"args\":[2,1]}", ModelState {
            accepted: true,
            is_unix: true,
            https: false,
            socket_id: 2,
            authority_id: 1,
            path_id: 1,
            active_socket: 2,
            reused: false,
        });
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    emit_state(output, "init", "[]", ModelState {
            ..
        });

    let pid = unix_test_pid();
    let sock_a = str("/tmp/silly-saul-unix-", pid, "-a.sock");
    let sock_b = str("/tmp/silly-saul-unix-", pid, "-b.sock");
    let srv_a = silly_unix_test_server_start(sock_a, "A");
    let srv_b = silly_unix_test_server_start(sock_b, "B");
    assert(srv_a != 0);
    assert(srv_b != 0);
    defer {
        silly_unix_test_server_stop(srv_a);
        silly_unix_test_server_stop(srv_b);
        delete_file(sock_a);
        delete_file(sock_b);
    }

    let url_a = str("http://[unix:", sock_a, "]/api");
    let url_b = str("http://[unix:", sock_b, "]/api");
    trace_parse_and_compose(output, url_a);

    let started = silly_client::start_client();
    assert(started.ok);
    var c = started.client;
    defer {
        let _ = silly_client::stop_client(c);
        var fin = silly_client::finish_client(c);
        while !fin.complete && fin.error == silly_client::ClientError.None {
            sleep_ms(1);
            fin = silly_client::finish_client(c);
        }
    }

    let _ = trace_connects_a(output, c, url_a, srv_a);
    trace_connects_b(output, c, url_b, srv_b);

    assert(!silly_client::valid_backend_url("http://[unix:relative.sock]/api"));
    emit_state(output, "parse-invalid", "{\"name\":\"parse\",\"args\":[false,true,false,0,1,1]}",
        ModelState {
            accepted: false,
            is_unix: false,
            https: false,
            socket_id: 0,
            authority_id: 0,
            path_id: 0,
            active_socket: 0,
            reused: false,
        });

    return output;
}
