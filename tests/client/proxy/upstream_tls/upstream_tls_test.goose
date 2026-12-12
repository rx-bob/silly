namespace upstream_tls_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.request;
import client.transport;
import client.types;

fn test_default_client_tls_resolution() {
    let resolved = silly_client::resolve_client_tls_options(silly_client::ClientOptions {
        ..
    });
    assert(resolved.ok);
    assert(resolved.policy.verify_peer == silly_client::UpstreamTlsVerify.Verify);
    assert(resolved.policy.cache_mode == silly_client::UpstreamTlsSessionCacheMode.Enabled);
    assert(resolved.policy.cache_capacity == 4096);
    assert(resolved.policy.cache_lifetime_seconds == 86400);
    assert(resolved.policy.ca_file == "");
}

fn test_conflicting_ca_file_rejected() {
    let started = silly_client::start_client(silly_client::ClientOptions {
        ca_file: "/tmp/a.pem",
        tls: silly_client::UpstreamTlsOptions {
            ca_file: "/tmp/b.pem",
            ..
        },
        ..
    });
    assert(!started.ok);
    assert(started.error == silly_client::ClientError.Invalid);

    let matching = silly_client::resolve_client_tls_options(silly_client::ClientOptions {
        ca_file: "/tmp/a.pem",
        tls: silly_client::UpstreamTlsOptions {
            ca_file: "/tmp/a.pem",
            ..
        },
        ..
    });
    assert(matching.ok);
    assert(matching.policy.ca_file == "/tmp/a.pem");
}

fn test_cache_bounds_validation() {
    let bad_cap_zero = silly_client::resolve_override_tls_options(silly_client::UpstreamTlsOptions {
        session_cache: silly_client::UpstreamTlsSessionCache {
            mode: silly_client::UpstreamTlsSessionCacheMode.Enabled,
            capacity: 0,
            lifetime_seconds: 60,
            ..
        },
        ..
    });
    assert(!bad_cap_zero.ok);
    assert(bad_cap_zero.error == silly_client::ClientError.Invalid);

    let bad_cap_high = silly_client::resolve_override_tls_options(silly_client::UpstreamTlsOptions {
        session_cache: silly_client::UpstreamTlsSessionCache {
            mode: silly_client::UpstreamTlsSessionCacheMode.Enabled,
            capacity: 1048577,
            lifetime_seconds: 60,
            ..
        },
        ..
    });
    assert(!bad_cap_high.ok);
    assert(bad_cap_high.error == silly_client::ClientError.Invalid);

    let bad_life = silly_client::resolve_override_tls_options(silly_client::UpstreamTlsOptions {
        session_cache: silly_client::UpstreamTlsSessionCache {
            mode: silly_client::UpstreamTlsSessionCacheMode.Enabled,
            capacity: 16,
            lifetime_seconds: 0,
            ..
        },
        ..
    });
    assert(!bad_life.ok);
    assert(bad_life.error == silly_client::ClientError.Invalid);

    let disabled = silly_client::resolve_override_tls_options(silly_client::UpstreamTlsOptions {
        session_cache: silly_client::UpstreamTlsSessionCache {
            mode: silly_client::UpstreamTlsSessionCacheMode.Disabled,
            capacity: 0,
            lifetime_seconds: 0,
            ..
        },
        ..
    });
    assert(disabled.ok);
    assert(disabled.policy.cache_mode == silly_client::UpstreamTlsSessionCacheMode.Disabled);
}

fn test_http_and_disabled_zero_lookups() {
    let started = silly_client::start_client(silly_client::ClientOptions {
        tls: silly_client::UpstreamTlsOptions {
            session_cache: silly_client::UpstreamTlsSessionCache {
                mode: silly_client::UpstreamTlsSessionCacheMode.Disabled,
                ..
            },
            ..
        },
        ..
    });
    assert(started.ok);
    let stats = silly_client::upstream_tls_stats(started.client);
    assert(stats.ok);
    assert(stats.stats.cache_lookups == 0);
    assert(stats.stats.entries_live == 0);
    assert(silly_client::stop_client(started.client).ok);
    var client = started.client;
    while true {
        let finished = silly_client::finish_client(client);
        assert(finished.error == silly_client::ClientError.None);
        if finished.complete {
            break;
        }
    }
}

fn::main() {
    upstream_tls_test::test_default_client_tls_resolution();
    upstream_tls_test::test_conflicting_ca_file_rejected();
    upstream_tls_test::test_cache_bounds_validation();
    upstream_tls_test::test_http_and_disabled_zero_lookups();
    print("upstream tls unit tests passed");
}
