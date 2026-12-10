namespace unix_upstream_test;

import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import cli.config;
import cli.configuration.scopes;
import cli.configuration.types;
import client.backend_pool;
import client.proxy_target;
import client.request;
import client.transport;
import client.types;

extern fn silly_unix_wire_start(path: const u8[:], tag: const u8[:], close_after_read: i64) -> i64;

extern fn silly_unix_wire_accepts(handle: i64) -> i64;

extern fn silly_unix_wire_requests(handle: i64) -> i64;

extern fn silly_unix_wire_stop(handle: i64);

extern fn unix_wire_pid() -> i32 = "getpid";

fn await_complete(req: silly_client::ClientRequest&) -> silly_client::ClientSnapshot {
    var attempts: i64 = 0;
    while attempts < 500 {
        let snap = silly_client::snapshot(req);
        if snap.status == silly_client::ClientStatus.Complete
            || snap.status == silly_client::ClientStatus.Failed {
            return snap;
        }
        sleep_ms(5);
        attempts += 1;
    }
    assert(false);
    return silly_client::ClientSnapshot {
        ok: false,
        ..
    };
}

fn read_all(req: silly_client::ClientRequest&) -> u8[>..] {
    defer {
        let _ = silly_client::release(req);
    }
    let snap = await_complete(req);
    assert(snap.ok);
    assert(snap.status == silly_client::ClientStatus.Complete);
    assert(snap.status_code == 200);
    var buf: u8[512] = [0; 512];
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

fn test_configuration_and_validation() {
    // Named pool common case
    var named = standalone::Config {
    };
    let named_yaml = str("listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.pools:\n  app:\n    backends: http://[unix:/run/app.sock]/api\n",
        "hosts:\n  example.test:\n    paths:\n      /:\n        proxy.reverse.url: {pool: app}\n");
    let named_res = standalone::parse_config("named.yml", named_yaml, named);
    assert(named_res.ok);
    assert(named.backend_pools.len == 1);

    // Inline pool
    var inline_cfg = standalone::Config {
    };
    let inline_yaml = str("listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n  example.test:\n    paths:\n",
        "      /:\n        proxy.reverse.url: http://[unix:/run/inline.sock]/v1\n");
    let inline_res = standalone::parse_config("inline.yml", inline_yaml, inline_cfg);
    assert(inline_res.ok);

    // Source-located errors for malformed Unix URLs
    let bad_urls = ["http://[unix:relative.sock]/api", "http://[unix:]/api",
        "http://[unix:/run/app.sock]:8080/api", "http://[unix:/run/app.sock/api",
        "ftp://[unix:/run/app.sock]/api", "http://[unix:/run/app.sock]/api#frag",
        "http://[unix:/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]/api"];
    for bad in bad_urls {
        assert(!silly_client::valid_backend_url(bad));
        var cfg = standalone::Config {
        };
        let yaml = str("listen: {host: 127.0.0.1, port: 8080}\n",
            "proxy.pools:\n  app:\n    backends: ", bad, "\n",
            "hosts:\n  example.test:\n    paths:\n      /:\n        proxy.reverse.url: {pool: app}\n");
        let res = standalone::parse_config("bad.yml", yaml, cfg);
        assert(!res.ok);
        assert(res.line == 4);
    }

    // Valid TCP/HTTPS URLs unchanged
    assert(silly_client::valid_backend_url("http://127.0.0.1:8080/api"));
    assert(silly_client::valid_backend_url("https://[::1]:8443/api"));
}

fn test_warm64(c: silly_client::Client, pid: i32) {
    let warm_sock = str("/tmp/silly-wire-unix-", pid, "-warm.sock");
    let srv_warm = silly_unix_wire_start(warm_sock, "W", 0);
    assert(srv_warm != 0);
    defer {
        silly_unix_wire_stop(srv_warm);
        delete_file(warm_sock);
    }
    let warm_pool = silly_client::register_backend_pool(c, "warm", [silly_client::Backend {
            url: str("http://[unix:", warm_sock, "]/warm"),
        }]);
    assert(warm_pool.ok);
    for idx in 64 {
        var wreq = silly_client::submit_proxy_request(c, str("/r/", idx),
            silly_client::RequestOptions {
                ..
            }, false, 2000, warm_pool.pool.id);
        assert(wreq.ok);
        let expected = str("W|GET|localhost|/warm/r/", idx);
        assert(read_all(wreq.request) == expected);
    }
    assert(silly_unix_wire_accepts(srv_warm) == 1);
    assert(silly_unix_wire_requests(srv_warm) == 64);
}

fn test_failover_and_once(c: silly_client::Client, url_a: u8[:], url_dead: u8[:],
    url_reset: u8[:], srv_reset: i64) {
    let failover_pool = silly_client::register_backend_pool(c, "failover",
        [silly_client::Backend {
            url: url_dead,
        }, silly_client::Backend {
            url: url_a,
        }]);
    assert(failover_pool.ok);
    var req_fo = silly_client::submit_proxy_request(c, "/failover",
        silly_client::RequestOptions {
            ..
        }, false, 2000, failover_pool.pool.id);
    assert(req_fo.ok);
    assert(read_all(req_fo.request) == "A|GET|localhost|/api/failover");

    let nr_pool = silly_client::register_backend_pool(c, "once",
        [silly_client::Backend {
            url: url_reset,
        }, silly_client::Backend {
            url: url_a,
        }]);
    assert(nr_pool.ok);
    var req_nr = silly_client::submit_proxy_request(c, "/once",
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "payload",
            ..
        }, false, 2000, nr_pool.pool.id);
    assert(req_nr.ok);
    let nr_snap = await_complete(req_nr.request);
    let _ = silly_client::release(req_nr.request);
    assert(nr_snap.status == silly_client::ClientStatus.Failed);
    assert(silly_unix_wire_requests(srv_reset) == 1);
}

fn test_host_and_distinct(c: silly_client::Client, url_a: u8[:], url_b: u8[:], sock_b: u8[:],
    srv_b: i64) {
    let pool_a = silly_client::register_backend_pool(c, "a", [silly_client::Backend {
            url: url_a,
        }]);
    let pool_b = silly_client::register_backend_pool(c, "b", [silly_client::Backend {
            url: url_b,
        }]);
    assert(pool_a.ok);
    assert(pool_b.ok);

    var req1 = silly_client::submit_proxy_request(c, "/items?x=1&y=2",
        silly_client::RequestOptions {
            method: "POST",
            headers: [silly_client::RequestHeader {
                name: "Host",
                value: "app.example.test",
            }],
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "hello",
            ..
        }, false, 2000, pool_a.pool.id);
    assert(req1.ok);
    assert(read_all(req1.request) == "A|POST|app.example.test|/api/items?x=1&y=2");

    var direct = silly_client::submit_request(c, str("http://[unix:", sock_b, "]/direct?q=7"));
    assert(direct.ok);
    assert(read_all(direct.request) == "B|GET|localhost|/direct?q=7");

    var req_b = silly_client::submit_proxy_request(c, "/distinct",
        silly_client::RequestOptions {
            ..
        }, false, 2000, pool_b.pool.id);
    assert(req_b.ok);
    assert(read_all(req_b.request) == "B|GET|localhost|/api/distinct");
    assert(silly_unix_wire_accepts(srv_b) == 2);
    assert(silly_unix_wire_requests(srv_b) == 2);
}

fn test_wire_pooling_failover_and_warm64() {
    let pid = unix_wire_pid();
    let sock_a = str("/tmp/silly-wire-unix-", pid, "-a.sock");
    let sock_b = str("/tmp/silly-wire-unix-", pid, "-b.sock");
    let sock_dead = str("/tmp/silly-wire-unix-", pid, "-dead.sock");
    let sock_reset = str("/tmp/silly-wire-unix-", pid, "-reset.sock");
    let srv_a = silly_unix_wire_start(sock_a, "A", 0);
    let srv_b = silly_unix_wire_start(sock_b, "B", 0);
    let srv_reset = silly_unix_wire_start(sock_reset, "R", 1);
    assert(srv_a != 0);
    assert(srv_b != 0);
    assert(srv_reset != 0);
    defer {
        silly_unix_wire_stop(srv_a);
        silly_unix_wire_stop(srv_b);
        silly_unix_wire_stop(srv_reset);
        delete_file(sock_a);
        delete_file(sock_b);
        delete_file(sock_reset);
    }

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

    let url_a = str("http://[unix:", sock_a, "]/api");
    let url_b = str("http://[unix:", sock_b, "]/api");
    let url_dead = str("http://[unix:", sock_dead, "]/api");
    let url_reset = str("http://[unix:", sock_reset, "]/api");

    test_host_and_distinct(c, url_a, url_b, sock_b, srv_b);
    test_failover_and_once(c, url_a, url_dead, url_reset, srv_reset);
    test_warm64(c, pid);
}

fn::main() {
    unix_upstream_test::test_configuration_and_validation();
    unix_upstream_test::test_wire_pooling_failover_and_warm64();
    print("unix-domain upstreams configuration, pooling, failover and warm64 passed");
}
