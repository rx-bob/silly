namespace upstream_http2_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.backend_pool;
import client.http2_policy;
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

fn finish_client_sync(client: silly_client::Client&) {
    assert(silly_client::stop_client(client).ok);
    while !silly_client::finish_client(client).complete {
        sleep_ms(1);
    }
}

fn test_pure_goose_policy_and_parsing() {
    assert(silly_client::upstream_http2_supported());
    let def = silly_client::resolve_client_http2_options(silly_client::UpstreamHttp2Options {
    });
    assert(def.ok);
    assert(def.policy.ratio == 0);
    assert(!def.policy.force_cleartext);
    assert(def.policy.max_concurrent_streams == 100);

    let bad_ratio = silly_client::resolve_client_http2_options(silly_client::UpstreamHttp2Options {
        ratio: 101,
        ..
    });
    assert(!bad_ratio.ok);
    assert(bad_ratio.error == silly_client::ClientError.Invalid);

    let bad_streams = silly_client::resolve_client_http2_options(silly_client::UpstreamHttp2Options {
        max_concurrent_streams: -1,
        ..
    });
    assert(!bad_streams.ok);
    assert(bad_streams.error == silly_client::ClientError.Invalid);

    var acc: i64 = 0;
    var h2_count: i64 = 0;
    for _ in 100 {
        let m = silly_client::select_upstream_http2_mode(true, 25, false, acc);
        if m == silly_client::UpstreamHttpVersionMode.Http2Tls {
            h2_count += 1;
        }
    }
    assert(h2_count == 25);
    assert(silly_client::select_upstream_http2_mode(false, 50, true, acc)
        == silly_client::UpstreamHttpVersionMode.Http11);
    assert(silly_client::select_upstream_http2_mode(false, 100, true, acc)
        == silly_client::UpstreamHttpVersionMode.Http2PriorKnowledge);

    let parsed = silly_client::parse_client_response("HTTP/2 200 \r\ncontent-type: text/plain\r\n\r\n", 200);
    assert(parsed.ok);
    assert(parsed.status_code == 200);
    let hint = silly_client::parse_client_response("HTTP/2 103 \r\nlink: </a.css>\r\n\r\n", 103,
        false, false, true);
    assert(hint.ok);
    assert(hint.status_code == 103);
}

fn test_tls_multiplexing(ca_file: const u8[:], h2_url: const u8[:]) {
    var started = silly_client::start_client(silly_client::ClientOptions {
        concurrency_max: 16,
        queue_max: 16,
        ca_file: ca_file,
        http2: silly_client::UpstreamHttp2Options {
            ratio: 100,
            max_concurrent_streams: 8,
            ..
        },
        ..
    });
    assert(started.ok);
    var client = started.client;
    var reqs: silly_client::ClientRequest[8] = [silly_client::ClientRequest {
    }; 8];
    for i in 8 {
        let sub = silly_client::submit_request(client, h2_url);
        assert(sub.ok);
        reqs[i] = sub.request;
    }
    for i in 8 {
        let snap = wait_until_done(reqs[i]);
        assert(snap.ok);
        assert(snap.status == silly_client::ClientStatus.Complete);
        assert(snap.status_code == 200);
        assert(snap.http_version == silly_client::ClientHttpVersion.Http2);
        assert(read_all(reqs[i]) == "slow-ok");
        assert(silly_client::release(reqs[i]).ok);
    }
    let stats = silly_client::upstream_http2_stats(client);
    assert(stats.ok);
    assert(stats.stats.sessions_created == 1);
    assert(stats.stats.streams_multiplexed >= 7);
    assert(stats.stats.h2_requests == 8);
    finish_client_sync(client);
}

fn assert_expect_body(client: silly_client::Client, url: const u8[:],
    opts: silly_client::RequestOptions, ver: silly_client::ClientHttpVersion, body: const u8[:]) {
        var r = silly_client::submit_request(client, url, opts);
        assert(r.ok);
        let s = wait_until_done(r.request);
        assert(s.status == silly_client::ClientStatus.Complete);
        assert(s.status_code == 200);
        assert(s.http_version == ver);
        assert(read_all(r.request) == body);
        assert(silly_client::release(r.request).ok);
    }

fn test_alpn_fallback_and_cleartext(ca_file: const u8[:], h1_tls_url: const u8[:],
    h2c_url: const u8[:], unix_h2c_url: const u8[:], h1_url: const u8[:]) {
        var started = silly_client::start_client(silly_client::ClientOptions {
            concurrency_max: 8,
            queue_max: 8,
            ca_file: ca_file,
            http2: silly_client::UpstreamHttp2Options {
                ratio: 100,
                max_concurrent_streams: 8,
                ..
            },
            ..
        });
        assert(started.ok);
        var client = started.client;
        let force_h2 = silly_client::UpstreamHttp2Options {
            ratio: 100,
            force_cleartext: silly_client::UpstreamHttp2Cleartext.Force,
            max_concurrent_streams: 8,
        };
        assert_expect_body(client, h1_tls_url, silly_client::RequestOptions {
        }, silly_client::ClientHttpVersion.Http11, "h1-tls-ok");
        assert_expect_body(client, h1_url, silly_client::RequestOptions {
        }, silly_client::ClientHttpVersion.Http11, "h1-ok");
        assert_expect_body(client, h2c_url, silly_client::RequestOptions {
            http2: force_h2,
            ..
        }, silly_client::ClientHttpVersion.Http2, "h2c-ok");
        assert_expect_body(client, unix_h2c_url, silly_client::RequestOptions {
            http2: force_h2,
            ..
        }, silly_client::ClientHttpVersion.Http2, "unix-h2c-ok");

        var r5 = silly_client::submit_request(client, h1_url, silly_client::RequestOptions {
            http2: force_h2,
            ..
        });
        assert(r5.ok);
        let s5 = wait_until_done(r5.request);
        assert(s5.status == silly_client::ClientStatus.Failed);
        assert(silly_client::release(r5.request).ok);
        finish_client_sync(client);
    }

fn test_stream_caps_and_isolation(ca_file: const u8[:], h2_slow_url: const u8[:],
    h2_peer_cap_url: const u8[:]) {
        var started = silly_client::start_client(silly_client::ClientOptions {
            concurrency_max: 16,
            queue_max: 16,
            ca_file: ca_file,
            http2: silly_client::UpstreamHttp2Options {
                ratio: 100,
                max_concurrent_streams: 2,
                ..
            },
            ..
        });
        assert(started.ok);
        var client = started.client;

        var reqs: silly_client::ClientRequest[4] = [silly_client::ClientRequest {
        }; 4];
        for i in 4 {
            let sub = silly_client::submit_request(client, h2_slow_url);
            assert(sub.ok);
            reqs[i] = sub.request;
        }
        for i in 4 {
            let snap = wait_until_done(reqs[i]);
            assert(snap.status == silly_client::ClientStatus.Complete);
            assert(snap.status_code == 200);
            assert(snap.http_version == silly_client::ClientHttpVersion.Http2);
            assert(silly_client::release(reqs[i]).ok);
        }
        let stats1 = silly_client::upstream_http2_stats(client);
        assert(stats1.ok);
        assert(stats1.stats.session_overflows >= 1);
        assert(stats1.stats.sessions_created >= 2);

        var reqs2: silly_client::ClientRequest[4] = [silly_client::ClientRequest {
        }; 4];
        for i in 4 {
            let sub = silly_client::submit_request(client, h2_peer_cap_url, silly_client::RequestOptions {
                http2: silly_client::UpstreamHttp2Options {
                    ratio: 100,
                    max_concurrent_streams: 8,
                    ..
                },
                ..
            });
            assert(sub.ok);
            reqs2[i] = sub.request;
        }
        for i in 4 {
            let snap = wait_until_done(reqs2[i]);
            assert(snap.status == silly_client::ClientStatus.Complete);
            assert(snap.status_code == 200);
            assert(silly_client::release(reqs2[i]).ok);
        }

        var v1 = silly_client::submit_request(client, h2_slow_url, silly_client::RequestOptions {
            tls: silly_client::UpstreamTlsOptions {
                verify_peer: silly_client::UpstreamTlsVerify.Skip,
                ..
            },
            ..
        });
        assert(v1.ok);
        assert(wait_until_done(v1.request).status == silly_client::ClientStatus.Complete);
        assert(silly_client::release(v1.request).ok);
        finish_client_sync(client);
    }

fn test_103_trailers_upload_and_disabled(ca_file: const u8[:], h2_rich_url: const u8[:],
    h2_url: const u8[:]) {
        var started = silly_client::start_client(silly_client::ClientOptions {
            concurrency_max: 8,
            queue_max: 8,
            ca_file: ca_file,
            http2: silly_client::UpstreamHttp2Options {
                ratio: 100,
                max_concurrent_streams: 8,
                ..
            },
            ..
        });
        assert(started.ok);
        var client = started.client;

        var sub = silly_client::submit_request(client, h2_rich_url, silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Stream,
            body_length: -1,
            capture_informational: true,
            ..
        });
        assert(sub.ok);
        assert(silly_client::write_upload(sub.request, "hello-h2").ok);
        assert(silly_client::finish_upload(sub.request).ok);
        let snap = wait_until_done(sub.request);
        assert(snap.status == silly_client::ClientStatus.Complete);
        assert(snap.status_code == 200);
        assert(snap.http_version == silly_client::ClientHttpVersion.Http2);
        let hint = silly_client::take_informational(sub.request);
        assert(hint.ok);
        assert(hint.status_code == 103);
        assert(read_all(sub.request) == "echo:hello-h2");
        let tr = silly_client::trailers(sub.request);
        assert(tr.ok);
        assert(silly_client::get_trailer(tr, "x-done").value == "yes");
        assert(silly_client::release(sub.request).ok);
        finish_client_sync(client);

        var off_started = silly_client::start_client(silly_client::ClientOptions {
            concurrency_max: 4,
            queue_max: 4,
            ca_file: ca_file,
            ..
        });
        assert(off_started.ok);
        var off_client = off_started.client;
        var off_sub = silly_client::submit_request(off_client, h2_url);
        assert(off_sub.ok);
        let off_snap = wait_until_done(off_sub.request);
        assert(off_snap.status == silly_client::ClientStatus.Complete);
        assert(off_snap.http_version == silly_client::ClientHttpVersion.Http11);
        assert(silly_client::release(off_sub.request).ok);
        let off_stats = silly_client::upstream_http2_stats(off_client);
        assert(off_stats.ok);
        assert(off_stats.stats.sessions_created == 0);
        finish_client_sync(off_client);
    }

fn test_backend_pool(ca_file: const u8[:], h2_url: const u8[:], h2_b_url: const u8[:]) {
    var started = silly_client::start_client(silly_client::ClientOptions {
        concurrency_max: 8,
        queue_max: 8,
        ca_file: ca_file,
        http2: silly_client::UpstreamHttp2Options {
            ratio: 100,
            max_concurrent_streams: 8,
            ..
        },
        ..
    });
    assert(started.ok);
    var client = started.client;
    let pool_res = silly_client::register_backend_pool(client, "h2pool", [
        silly_client::Backend {
            url: h2_url,
            weight: 1,
        },
        silly_client::Backend {
            url: h2_b_url,
            weight: 2,
        },
        ], silly_client::BackendBalancer.RoundRobin);
    assert(pool_res.ok);
    for _ in 6 {
        var req = silly_client::submit_proxy_request(client, "/ok", silly_client::RequestOptions {
            ..
        }, false, 2000, pool_res.pool.id);
        assert(req.ok);
        let snap = wait_until_done(req.request);
        assert(snap.status == silly_client::ClientStatus.Complete);
        assert(snap.status_code == 200);
        assert(snap.http_version == silly_client::ClientHttpVersion.Http2);
        assert(silly_client::release(req.request).ok);
    }
    finish_client_sync(client);
}

fn test_ratio50(ca_file: const u8[:], h2_url: const u8[:], h1_url: const u8[:]) {
    var half_started = silly_client::start_client(silly_client::ClientOptions {
        concurrency_max: 4,
        queue_max: 4,
        ca_file: ca_file,
        http2: silly_client::UpstreamHttp2Options {
            ratio: 50,
            max_concurrent_streams: 8,
            ..
        },
        ..
    });
    assert(half_started.ok);
    var half_client = half_started.client;
    var h2_seen: i64 = 0;
    var h1_seen: i64 = 0;
    for _ in 10 {
        var r = silly_client::submit_request(half_client, h2_url);
        assert(r.ok);
        let s = wait_until_done(r.request);
        assert(s.status == silly_client::ClientStatus.Complete);
        if s.http_version == silly_client::ClientHttpVersion.Http2 {
            h2_seen += 1;
        } else {
            h1_seen += 1;
        }
        assert(silly_client::release(r.request).ok);
    }
    assert(h2_seen == 5);
    assert(h1_seen == 5);
    var r_http = silly_client::submit_request(half_client, h1_url, silly_client::RequestOptions {
        http2: silly_client::UpstreamHttp2Options {
            force_cleartext: silly_client::UpstreamHttp2Cleartext.Force,
            ..
        },
        ..
    });
    assert(r_http.ok);
    let s_http = wait_until_done(r_http.request);
    assert(s_http.http_version == silly_client::ClientHttpVersion.Http11);
    assert(silly_client::release(r_http.request).ok);
    finish_client_sync(half_client);
}

fn::main() {
    upstream_http2_test::test_pure_goose_policy_and_parsing();
    let argv = args();
    if argv.len < 2 {
        print("upstream_http2_test unit passed");
        return;
    }
    assert(argv.len >= 12);
    let ca_file = argv[1];
    let h2_url = argv[2];
    let h1_tls_url = argv[3];
    let h2c_url = argv[4];
    let unix_h2c_url = argv[5];
    let h1_url = argv[6];
    let h2_peer_cap_url = argv[7];
    let h2_b_url = argv[8];
    let h2_slow_url = argv[9];
    let h2_rich_url = argv[10];
    let h2_ratio_url = argv[11];
    upstream_http2_test::test_tls_multiplexing(ca_file, h2_slow_url);
    upstream_http2_test::test_alpn_fallback_and_cleartext(
        ca_file, h1_tls_url, h2c_url, unix_h2c_url, h1_url);
    upstream_http2_test::test_stream_caps_and_isolation(
        ca_file, h2_slow_url, h2_peer_cap_url);
    upstream_http2_test::test_103_trailers_upload_and_disabled(
        ca_file, h2_rich_url, h1_tls_url);
    upstream_http2_test::test_backend_pool(ca_file, h2_url, h2_b_url);
    upstream_http2_test::test_ratio50(ca_file, h2_ratio_url, h1_url);
    print("upstream_http2_test passed");
}
