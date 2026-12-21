import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../../";

fn test_default_resolution() {
    let res = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        ..
    });
    assert(res.ok);
    assert(res.error == silly_client::ClientError.None);
    assert(res.policy.ratio == 0);
    assert(!res.policy.ecn);
    assert(res.policy.max_concurrent_streams == 100);
}

fn test_invalid_bounds() {
    let bad_ratio_low = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        ratio: -2,
        ..
    });
    assert(!bad_ratio_low.ok);
    assert(bad_ratio_low.error == silly_client::ClientError.Invalid);

    let bad_ratio_high = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        ratio: 101,
        ..
    });
    assert(!bad_ratio_high.ok);
    assert(bad_ratio_high.error == silly_client::ClientError.Invalid);

    let bad_streams_low = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        max_concurrent_streams: -1,
        ..
    });
    assert(!bad_streams_low.ok);
    assert(bad_streams_low.error == silly_client::ClientError.Invalid);

    let bad_streams_high = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        max_concurrent_streams: 2147483648,
        ..
    });
    assert(!bad_streams_high.ok);
    assert(bad_streams_high.error == silly_client::ClientError.Invalid);

    let bad_override = silly_client::resolve_override_http3_options(silly_client::UpstreamHttp3Options {
        ratio: 101,
        ..
    });
    assert(!bad_override.ok);
    assert(bad_override.error == silly_client::ClientError.Invalid);
}

fn test_override_merging() {
    let root = silly_client::ResolvedUpstreamHttp3 {
        ratio: 25,
        ecn: true,
        max_concurrent_streams: 64,
    };
    let empty_ov = silly_client::UpstreamHttp3Options {
        ..
    };
    assert(!silly_client::has_http3_override(empty_ov));
    let merged_empty = silly_client::merge_http3_options(root, empty_ov);
    assert(merged_empty.ratio == 25);
    assert(merged_empty.ecn);
    assert(merged_empty.max_concurrent_streams == 64);

    let ov = silly_client::UpstreamHttp3Options {
        ratio: 50,
        ecn: silly_client::UpstreamHttp3Ecn.Off,
        max_concurrent_streams: 200,
    };
    assert(silly_client::has_http3_override(ov));
    let merged = silly_client::merge_http3_options(root, ov);
    assert(merged.ratio == 50);
    assert(!merged.ecn);
    assert(merged.max_concurrent_streams == 200);
}

fn test_weighted_selection() {
    var acc: i64 = 0;

    // 0% ratio: never selected, acc untouched
    for i in 10 {
        assert(!silly_client::select_upstream_http3(true, false, false, 0, acc));
        assert(acc == 0);
    }

    // Bypass cases: cleartext, unix, proxy_protocol
    assert(!silly_client::select_upstream_http3(false, false, false, 100, acc));
    assert(acc == 0);
    assert(!silly_client::select_upstream_http3(true, true, false, 100, acc));
    assert(acc == 0);
    assert(!silly_client::select_upstream_http3(true, false, true, 100, acc));
    assert(acc == 0);

    // 100% ratio on eligible HTTPS
    for i in 10 {
        assert(silly_client::select_upstream_http3(true, false, false, 100, acc));
    }

    // 25%, 50%, 75% over 100 calls
    let ratios = [25, 50, 75];
    for r in ratios {
        acc = 0;
        var hits: i64 = 0;
        for i in 100 {
            if silly_client::select_upstream_http3(true, false, false, r, acc) {
                hits += 1;
            }
            assert(acc >= 0 && acc <= 99);
        }
        assert(hits == r);
    }
}

fn test_http3_status_and_version() {
    assert(silly_client::client_http_version_from_code(4) == silly_client::ClientHttpVersion.Http3);
    assert(silly_client::parse_status_line_code("HTTP/3 200") == 200);
    assert(silly_client::parse_status_line_code("HTTP/3 103 Early Hints") == 103);
    assert(silly_client::parse_status_line_code("HTTP/3 200OK") == -1);
    assert(silly_client::parse_status_line_code("HTTP/3 99") == -1);
}

fn main() {
    test_default_resolution();
    test_invalid_bounds();
    test_override_merging();
    test_weighted_selection();
    test_http3_status_and_version();
}
