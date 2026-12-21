import client from "../../../packages/client";
import h3 from "../../../packages/client/h3";
import quill from "../../../vendors/quill";
import silly from "../../../";

fn test_client_options_http3_validation() {
    let bad = silly_client::start_client(silly_client::ClientOptions {
        http3: silly_client::UpstreamHttp3Options {
            ratio: 101,
            ..
        },
        ..
    });
    assert(!bad.ok);
    assert(bad.error == silly_client::ClientError.Invalid);

    let zero = silly_client::start_client(silly_client::ClientOptions {
        http3: silly_client::UpstreamHttp3Options {
            ratio: 0,
            ..
        },
        ..
    });
    assert(zero.ok);
    let st = silly_client::upstream_http3_stats(zero.client);
    assert(st.ok);
    assert(st.stats.h3_requests == 0);
    assert(st.stats.sessions_created == 0);
    var c = zero.client;
    let _ = silly_client::stop_client(c);
    while !silly_client::finish_client(c).complete {
    }
}

fn test_request_options_http3_validation() {
    let started = silly_client::start_client(silly_client::ClientOptions {
        ..
    });
    assert(started.ok);
    let bad_req = silly_client::submit_request(started.client, "https://example.com/", silly_client::RequestOptions {
        http3: silly_client::UpstreamHttp3Options {
            ratio: 101,
            ..
        },
        ..
    });
    assert(!bad_req.ok);
    assert(bad_req.error == silly_client::ClientError.Invalid);
    var c = started.client;
    let _ = silly_client::stop_client(c);
    let _ = silly_client::finish_client(c);
}

fn test_invalid_client_http3_stats() {
    let st = silly_client::upstream_http3_stats(silly_client::Client {
    });
    assert(!st.ok);
    assert(st.error == silly_client::ClientError.Invalid);
}

fn main() {
    test_client_options_http3_validation();
    test_request_options_http3_validation();
    test_invalid_client_http3_stats();
}
