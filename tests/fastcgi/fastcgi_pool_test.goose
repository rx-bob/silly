namespace fastcgi_pool_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn check(cond: bool, msg: const u8[:]) {
    let _ = msg;
    assert(cond);
}

fn test_resolve_endpoint() {
    var ep_v4 = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Tcp,
        host: "127.0.0.1",
        port: 9000,
    };
    check(silly::fastcgi_resolve_endpoint(ep_v4), "resolve ipv4");
    check(ep_v4.resolved_addr == "127.0.0.1", "ipv4 resolved_addr");

    var ep_v6 = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Tcp,
        host: "::1",
        port: 9000,
    };
    check(silly::fastcgi_resolve_endpoint(ep_v6), "resolve ipv6");
    check(ep_v6.resolved_addr == "::1", "ipv6 resolved_addr");

    var ep_local = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Tcp,
        host: "localhost",
        port: 9000,
    };
    check(silly::fastcgi_resolve_endpoint(ep_local), "resolve localhost");
    check(ep_local.resolved_addr.len > 0, "localhost resolved_addr non-empty");

    var ep_bad = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Tcp,
        host: "",
        port: 9000,
    };
    check(!silly::fastcgi_resolve_endpoint(ep_bad), "empty host fails");

    var ep_unix = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Unix,
        unix_path: "/tmp/php-fpm.sock",
    };
    check(silly::fastcgi_resolve_endpoint(ep_unix), "valid unix path");

    var ep_unix_empty = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Unix,
        unix_path: "",
    };
    check(!silly::fastcgi_resolve_endpoint(ep_unix_empty), "empty unix path fails");

    var ep_unix_nul = silly::FastCgiEndpoint {
        kind: silly::FcgiEndpointKind.Unix,
        unix_path: "/tmp/a\0b",
    };
    check(!silly::fastcgi_resolve_endpoint(ep_unix_nul), "nul unix path fails");
}

fn test_lifo_reuse() {
    var pool = silly::FastCgiPool {
    };
    let p1 = silly_transport::wake_pair();
    let p2 = silly_transport::wake_pair();
    check(p1.status == silly_transport::IoStatus.Ready, "wake_pair 1");
    check(p2.status == silly_transport::IoStatus.Ready, "wake_pair 2");

    silly::fastcgi_pool_release(pool, 1, p1.reader.fd, 1000, 5000);
    silly::fastcgi_pool_release(pool, 1, p2.reader.fd, 1000, 5000);
    check(pool.slots.len == 2, "pool has 2 slots");

    let got1 = silly::fastcgi_pool_acquire(pool, 1, 2000, 5000);
    check(got1 == p2.reader.fd, "LIFO returns p2 first");
    let got2 = silly::fastcgi_pool_acquire(pool, 1, 2000, 5000);
    check(got2 == p1.reader.fd, "LIFO returns p1 second");
    check(pool.reused_count == 2, "reused_count == 2");
    check(pool.slots.len == 0, "pool empty after acquire");

    var d1r = p1.reader;
    var d1w = p1.writer;
    var d2r = p2.reader;
    var d2w = p2.writer;
    let _ = silly_transport::close(d1r);
    let _ = silly_transport::close(d1w);
    let _ = silly_transport::close(d2r);
    let _ = silly_transport::close(d2w);
}

fn test_keepalive_zero_closes() {
    var pool = silly::FastCgiPool {
    };
    let p = silly_transport::wake_pair();
    check(p.status == silly_transport::IoStatus.Ready, "wake_pair");

    silly::fastcgi_pool_release(pool, 1, p.reader.fd, 1000, 0);
    check(pool.slots.len == 0, "keepalive 0 does not pool");
    check(pool.closed_count == 1, "keepalive 0 closes fd");

    var dw = p.writer;
    let _ = silly_transport::close(dw);
}

fn test_idle_expiry() {
    var pool = silly::FastCgiPool {
    };
    let p = silly_transport::wake_pair();
    check(p.status == silly_transport::IoStatus.Ready, "wake_pair");

    silly::fastcgi_pool_release(pool, 1, p.reader.fd, 1000, 5000);
    let got = silly::fastcgi_pool_acquire(pool, 1, 6000, 5000);
    check(got == -1, "expired slot not reused");
    check(pool.slots.len == 0, "expired slot removed");
    check(pool.closed_count == 1, "expired slot closed");

    var dw = p.writer;
    let _ = silly_transport::close(dw);
}

fn test_stale_peer_eof() {
    var pool = silly::FastCgiPool {
    };
    let p = silly_transport::wake_pair();
    check(p.status == silly_transport::IoStatus.Ready, "wake_pair");

    silly::fastcgi_pool_release(pool, 1, p.reader.fd, 1000, 5000);
    var dw = p.writer;
    let _ = silly_transport::close(dw);

    let got = silly::fastcgi_pool_acquire(pool, 1, 2000, 5000);
    check(got == -1, "stale peer EOF rejected");
    check(pool.slots.len == 0, "stale slot removed");
    check(pool.closed_count == 1, "stale fd closed");
}

fn test_capacity_overflow_and_close_all() {
    var pool = silly::FastCgiPool {
    };
    var writers: silly_transport::Descriptor[..65] = [];
    for i in 0..65 {
        let p = silly_transport::wake_pair();
        check(p.status == silly_transport::IoStatus.Ready, "wake_pair cap");
        writers.push(p.writer);
        silly::fastcgi_pool_release(pool, 1, p.reader.fd, 1000 + i, 60000);
    }
    check(pool.slots.len == silly::FCGI_POOL_CAP, "pool capped at 64");
    check(pool.closed_count == 1, "oldest slot evicted and closed");

    silly::fastcgi_pool_close_all(pool);
    check(pool.slots.len == 0, "close_all clears slots");
    check(pool.closed_count == 65, "all 65 fds closed");

    for i in 0..writers.len {
        var dw = writers[i];
        let _ = silly_transport::close(dw);
    }
}

fn::main() {
    fastcgi_pool_test::test_resolve_endpoint();
    fastcgi_pool_test::test_lifo_reuse();
    fastcgi_pool_test::test_keepalive_zero_closes();
    fastcgi_pool_test::test_idle_expiry();
    fastcgi_pool_test::test_stale_peer_eof();
    fastcgi_pool_test::test_capacity_overflow_and_close_all();
}
