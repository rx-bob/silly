namespace upstream_expect_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.backend_pool;
import client.expect_policy;
import client.http2_policy;
import client.proxy_types;
import client.request;
import client.response;
import client.transport;
import client.types;

fn wait_until_done(req: silly_client::ClientRequest) -> silly_client::ClientSnapshot {
    var snap = silly_client::snapshot(req);
    while snap.ok && (snap.status == silly_client::ClientStatus.Queued
        || snap.status == silly_client::ClientStatus.Active) {
            sleep_ms(2);
            snap = silly_client::snapshot(req);
    }
    return snap;
}

fn read_all(req: silly_client::ClientRequest) -> u8[>..] {
    var out: u8[>..] = [];
    var buf: u8[8192] = [0; 8192];
    while true {
        let r = silly_client::read(req, buf);
        assert(r.ok);
        if r.count > 0 {
            out.append(buf[..r.count]);
            continue;
        }
        let snap = silly_client::snapshot(req);
        if snap.status == silly_client::ClientStatus.Complete && snap.pending_bytes == 0 {
            break;
        }
        sleep_ms(1);
    }
    return out;
}

fn finish_client_sync(c: silly_client::Client&) {
    assert(silly_client::stop_client(c).ok);
    while !silly_client::finish_client(c).complete {
        sleep_ms(1);
    }
}

fn join_url(base: const u8[:], path: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(base);
    out.append(path);
    return out;
}

fn test_policy_unit() {
    let co = silly_client::ClientOptions {
    };
    assert(co.expect == silly_client::UpstreamExpect.Off);
    assert(co.expect_timeout_ms == silly_client::DEFAULT_EXPECT_TIMEOUT_MS);

    assert((silly_client::RequestOptions {
    }).expect == silly_client::UpstreamExpect.Inherit);
    assert((silly_client::RequestOptions {
    }).expect_timeout_ms == -1);

    let po = silly_client::ProxyOptions {
        client: silly_client::Client {
        },
    };
    assert(po.expect == silly_client::UpstreamExpect.Inherit);
    assert(po.expect_timeout_ms == -1);

    assert(silly_client::resolve_client_expect(silly_client::UpstreamExpect.Inherit)
        == silly_client::UpstreamExpect.Off);
    assert(silly_client::resolve_client_expect(silly_client::UpstreamExpect.Off)
        == silly_client::UpstreamExpect.Off);
    assert(silly_client::resolve_client_expect(silly_client::UpstreamExpect.On)
        == silly_client::UpstreamExpect.On);

    assert(!silly_client::expect_applicable(
        silly_client::UpstreamExpect.Off, "POST", silly_client::ClientBodyMode.Buffered, 5, -1));
    assert(!silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "HEAD", silly_client::ClientBodyMode.Stream, 0, -1));
    assert(!silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "GET", silly_client::ClientBodyMode.None, 0, -1));
    assert(!silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "POST", silly_client::ClientBodyMode.Buffered, 0, -1));
    assert(!silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "POST", silly_client::ClientBodyMode.Stream, 0, 0));
    assert(silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "POST", silly_client::ClientBodyMode.Buffered, 5, -1));
    assert(silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "POST", silly_client::ClientBodyMode.Stream, 0, -1));
    assert(silly_client::expect_applicable(
        silly_client::UpstreamExpect.On, "PUT", silly_client::ClientBodyMode.Stream, 0, 128));

    assert(silly_client::start_client(silly_client::ClientOptions {
        expect_timeout_ms: 0,
        ..
    }).error == silly_client::ClientError.Invalid);
    assert(silly_client::start_client(silly_client::ClientOptions {
        expect_timeout_ms: 300001,
        ..
    }).error == silly_client::ClientError.Invalid);

    var started = silly_client::start_client(silly_client::ClientOptions {
    });
    assert(started.ok);
    let bad_to = silly_client::submit_request(started.client, "http://127.0.0.1:1/x",
        silly_client::RequestOptions {
            expect_timeout_ms: 0,
            ..
        });
    assert(!bad_to.ok && bad_to.error == silly_client::ClientError.Invalid);

    let bad_hdr = silly_client::submit_request(started.client, "http://127.0.0.1:1/x",
        silly_client::RequestOptions {
            headers: [silly_client::RequestHeader {
                name: "Expect",
                value: "100-continue",
            }],
            ..
        });
    assert(!bad_hdr.ok && bad_hdr.error == silly_client::ClientError.Invalid);
    finish_client_sync(started.client);
}

fn test_live_h1(h1_base: const u8[:]) {
    var started = silly_client::start_client(silly_client::ClientOptions {
        expect: silly_client::UpstreamExpect.On,
        expect_timeout_ms: 1000,
        ..
    });
    assert(started.ok);

    // 1. Chunked streaming upload with 100 Continue
    var r1 = silly_client::submit_request(started.client,
        join_url(h1_base, "/expect-continue-chunked"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Stream,
            body_length: -1,
            ..
        });
    assert(r1.ok);
    var s1 = silly_client::snapshot(r1.request);
    while s1.ok && s1.expect_state == silly_client::ExpectUploadState.Waiting
        && (s1.status == silly_client::ClientStatus.Queued
        || s1.status == silly_client::ClientStatus.Active) {
            sleep_ms(2);
            s1 = silly_client::snapshot(r1.request);
    }
    assert(s1.expect_state == silly_client::ExpectUploadState.Continue);
    assert(silly_client::write_upload(r1.request, "hello ").ok);
    assert(silly_client::write_upload(r1.request, "world").ok);
    assert(silly_client::finish_upload(r1.request).ok);
    s1 = wait_until_done(r1.request);
    assert(s1.status == silly_client::ClientStatus.Complete && s1.status_code == 200);
    assert(read_all(r1.request) == "ok:hello world");
    assert(silly_client::release(r1.request).ok);

    // 2. Fixed-length streaming upload with 100 Continue
    var r2 = silly_client::submit_request(started.client,
        join_url(h1_base, "/expect-continue-fixed"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Stream,
            body_length: 11,
            ..
        });
    assert(r2.ok);
    var s2 = silly_client::snapshot(r2.request);
    while s2.ok && s2.expect_state == silly_client::ExpectUploadState.Waiting
        && (s2.status == silly_client::ClientStatus.Queued
        || s2.status == silly_client::ClientStatus.Active) {
            sleep_ms(2);
            s2 = silly_client::snapshot(r2.request);
    }
    assert(s2.expect_state == silly_client::ExpectUploadState.Continue);
    assert(silly_client::write_upload(r2.request, "fixed-12345").ok);
    assert(silly_client::finish_upload(r2.request).ok);
    s2 = wait_until_done(r2.request);
    assert(s2.status == silly_client::ClientStatus.Complete && s2.status_code == 200);
    assert(read_all(r2.request) == "ok:fixed-12345");
    assert(silly_client::release(r2.request).ok);

    // 3. Early 413 rejection -> zero body uploaded -> subsequent GET /health succeeds
    var r3 = silly_client::submit_request(started.client,
        join_url(h1_base, "/expect-early-413"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Stream,
            body_length: -1,
            ..
        });
    assert(r3.ok);
    var s3 = wait_until_done(r3.request);
    assert(s3.expect_state == silly_client::ExpectUploadState.Rejected);
    assert(s3.status == silly_client::ClientStatus.Complete && s3.status_code == 413);
    let rej_up = silly_client::write_upload(r3.request, "should-not-send");
    assert(!rej_up.ok && rej_up.error == silly_client::ClientError.Invalid);
    assert(read_all(r3.request) == "too-large");
    assert(silly_client::release(r3.request).ok);

    var r3b = silly_client::submit_request(started.client, join_url(h1_base, "/health"));
    assert(r3b.ok);
    let s3b = wait_until_done(r3b.request);
    assert(s3b.status == silly_client::ClientStatus.Complete && s3b.status_code == 200);
    assert(silly_client::release(r3b.request).ok);

    // 4. Early 401 on Buffered upload
    var r4 = silly_client::submit_request(started.client,
        join_url(h1_base, "/expect-early-401"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "secret-payload",
            ..
        });
    assert(r4.ok);
    let s4 = wait_until_done(r4.request);
    assert(s4.expect_state == silly_client::ExpectUploadState.Rejected);
    assert(s4.status == silly_client::ClientStatus.Complete && s4.status_code == 401);
    assert(silly_client::release(r4.request).ok);

    // 5. Mid-upload 413 after 100 Continue
    var r5 = silly_client::submit_request(started.client,
        join_url(h1_base, "/expect-mid-413"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Stream,
            body_length: -1,
            ..
        });
    assert(r5.ok);
    var s5 = silly_client::snapshot(r5.request);
    while s5.ok && s5.expect_state == silly_client::ExpectUploadState.Waiting
        && (s5.status == silly_client::ClientStatus.Queued
        || s5.status == silly_client::ClientStatus.Active) {
            sleep_ms(2);
            s5 = silly_client::snapshot(r5.request);
    }
    assert(s5.expect_state == silly_client::ExpectUploadState.Continue);
    assert(silly_client::write_upload(r5.request, "first-chunk").ok);
    s5 = wait_until_done(r5.request);
    assert(s5.expect_state == silly_client::ExpectUploadState.Rejected);
    assert(s5.status == silly_client::ClientStatus.Complete && s5.status_code == 413);
    assert(silly_client::release(r5.request).ok);

    // 6. 103 before 100 and 100 before 103
    for path in["/expect-103-100", "/expect-100-103"] {
        var r6 = silly_client::submit_request(started.client, join_url(h1_base, path),
            silly_client::RequestOptions {
                method: "POST",
                body_mode: silly_client::ClientBodyMode.Buffered,
                body: "hint-body",
                capture_informational: true,
                ..
            });
        assert(r6.ok);
        let s6 = wait_until_done(r6.request);
        assert(s6.status == silly_client::ClientStatus.Complete && s6.status_code == 200);
        assert(s6.expect_state == silly_client::ExpectUploadState.Continue);
        assert(s6.informational_pending >= 1);
        assert(silly_client::release(r6.request).ok);
    }

    // 7. Expect timeout fallback (50ms)
    var r7 = silly_client::submit_request(started.client,
        join_url(h1_base, "/expect-timeout"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "timeout-body",
            expect_timeout_ms: 50,
            ..
        });
    assert(r7.ok);
    let s7 = wait_until_done(r7.request);
    assert(s7.expect_state == silly_client::ExpectUploadState.TimedOut);
    assert(s7.status == silly_client::ClientStatus.Complete && s7.status_code == 200);
    assert(read_all(r7.request) == "ok:timeout-body");
    assert(silly_client::release(r7.request).ok);

    // 8. Override Off and bodyless GET never send Expect
    var r8 = silly_client::submit_request(started.client,
        join_url(h1_base, "/no-expect"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "fast",
            expect: silly_client::UpstreamExpect.Off,
            ..
        });
    assert(r8.ok);
    let s8 = wait_until_done(r8.request);
    assert(s8.status == silly_client::ClientStatus.Complete && s8.status_code == 200);
    assert(s8.expect_state == silly_client::ExpectUploadState.None);
    assert(silly_client::release(r8.request).ok);

    var r9 = silly_client::submit_request(started.client,
        join_url(h1_base, "/no-expect-get"));
    assert(r9.ok);
    let s9 = wait_until_done(r9.request);
    assert(s9.status == silly_client::ClientStatus.Complete && s9.status_code == 200);
    assert(s9.expect_state == silly_client::ExpectUploadState.None);
    assert(silly_client::release(r9.request).ok);

    finish_client_sync(started.client);
}

fn test_live_h2(ca_file: const u8[:], h2_url: const u8[:], h2c_url: const u8[:]) {
    var started = silly_client::start_client(silly_client::ClientOptions {
        ca_file: ca_file,
        expect: silly_client::UpstreamExpect.On,
        http2: silly_client::UpstreamHttp2Options {
            ratio: 100,
            force_cleartext: silly_client::UpstreamHttp2Cleartext.Force,
            ..
        },
        ..
    });
    assert(started.ok);

    for base in[h2_url, h2c_url] {
        var r_ok1 = silly_client::submit_request(started.client, join_url(base, "/ok"));
        assert(r_ok1.ok);
        let s_ok1 = wait_until_done(r_ok1.request);
        assert(s_ok1.status == silly_client::ClientStatus.Complete && s_ok1.status_code == 200);
        assert(s_ok1.http_version == silly_client::ClientHttpVersion.Http2);
        assert(silly_client::release(r_ok1.request).ok);

        var r_rej = silly_client::submit_request(started.client,
            join_url(base, "/expect-early-413"),
            silly_client::RequestOptions {
                method: "POST",
                body_mode: silly_client::ClientBodyMode.Buffered,
                body: "should-not-send-h2",
                ..
            });
        assert(r_rej.ok);
        let s_rej = wait_until_done(r_rej.request);
        assert(s_rej.status == silly_client::ClientStatus.Complete && s_rej.status_code == 413);
        assert(s_rej.expect_state == silly_client::ExpectUploadState.Rejected);
        assert(silly_client::release(r_rej.request).ok);

        var r_ok2 = silly_client::submit_request(started.client, join_url(base, "/ok"));
        assert(r_ok2.ok);
        let s_ok2 = wait_until_done(r_ok2.request);
        assert(s_ok2.status == silly_client::ClientStatus.Complete && s_ok2.status_code == 200);
        assert(s_ok2.http_version == silly_client::ClientHttpVersion.Http2);
        assert(silly_client::release(r_ok2.request).ok);
    }

    finish_client_sync(started.client);
}

fn test_live_pool(refused_url: const u8[:], h1_base: const u8[:]) {
    var started = silly_client::start_client(silly_client::ClientOptions {
        expect: silly_client::UpstreamExpect.On,
        ..
    });
    assert(started.ok);

    var p1 = silly_client::register_backend_pool(started.client, "failover",
        [silly_client::Backend {
            url: refused_url,
            weight: 100,
        }, silly_client::Backend {
            url: h1_base,
            weight: 1,
        }]);
    assert(p1.ok);
    var r1 = silly_client::submit_proxy_request(started.client, "/expect-continue-fixed",
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "pool-123456",
            ..
        }, false, 2000, p1.pool.id);
    assert(r1.ok);
    let s1 = wait_until_done(r1.request);
    assert(s1.status == silly_client::ClientStatus.Complete && s1.status_code == 200);
    assert(silly_client::release(r1.request).ok);

    var p2 = silly_client::register_backend_pool(started.client, "no-retry-413",
        [silly_client::Backend {
            url: h1_base,
            weight: 100,
        }, silly_client::Backend {
            url: h1_base,
            weight: 1,
        }]);
    assert(p2.ok);
    var r2 = silly_client::submit_proxy_request(started.client, "/expect-early-413",
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "pool-413",
            ..
        }, false, 2000, p2.pool.id);
    assert(r2.ok);
    let s2 = wait_until_done(r2.request);
    assert(s2.status == silly_client::ClientStatus.Complete && s2.status_code == 413);
    assert(silly_client::release(r2.request).ok);

    finish_client_sync(started.client);
}

fn::main() {
    upstream_expect_test::test_policy_unit();
    let argv = args();
    if argv.len < 2 {
        print("upstream_expect_test unit passed");
        return;
    }
    assert(argv.len >= 6);
    upstream_expect_test::test_live_h1(argv[1]);
    upstream_expect_test::test_live_h2(argv[2], argv[3], argv[4]);
    upstream_expect_test::test_live_pool(argv[5], argv[1]);
    print("upstream_expect_test passed");
}
