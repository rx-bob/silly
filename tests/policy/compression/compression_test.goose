import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import .compression_headers_test;
import .compression_stream_test;

fn assert_codec(actual: silly::CompressionCodec, expected: silly::CompressionCodec) {
    assert(actual == expected);
}

fn test_option_validation() {
    assert(silly::valid_compression_options(silly::compression_off()));
    assert(silly::valid_compression_options(silly::compression_on()));
    assert(silly::valid_compression_options(silly::compression_gzip_only()));

    var o = silly::compression_on();
    o.gzip_quality = 0;
    o.brotli_quality = 0;
    o.zstd_quality = 1;
    o.min_size = 0;
    assert(silly::valid_compression_options(o));

    o.gzip_quality = 9;
    o.brotli_quality = 11;
    o.zstd_quality = 22;
    assert(silly::valid_compression_options(o));

    var bad = silly::compression_on();
    bad.gzip_quality = -1;
    assert(!silly::valid_compression_options(bad));
    bad.gzip_quality = 10;
    assert(!silly::valid_compression_options(bad));

    bad = silly::compression_on();
    bad.brotli_quality = -1;
    assert(!silly::valid_compression_options(bad));
    bad.brotli_quality = 12;
    assert(!silly::valid_compression_options(bad));

    bad = silly::compression_on();
    bad.zstd_quality = 0;
    assert(!silly::valid_compression_options(bad));
    bad.zstd_quality = 23;
    assert(!silly::valid_compression_options(bad));

    bad = silly::compression_on();
    bad.min_size = -1;
    assert(!silly::valid_compression_options(bad));

    assert(silly::compression_codec_token(silly::CompressionCodec.Brotli) == "br");
    assert(silly::compression_codec_token(silly::CompressionCodec.Zstd) == "zstd");
    assert(silly::compression_codec_token(silly::CompressionCodec.Gzip) == "gzip");
    assert(silly::compression_codec_token(silly::CompressionCodec.Identity) == "");

    var q_opts = silly::compression_on();
    q_opts.gzip_quality = 6;
    q_opts.brotli_quality = 4;
    q_opts.zstd_quality = 5;
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Gzip) == 6);
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Brotli) == 4);
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Zstd) == 5);
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Identity) == 0);
}

fn test_compression_hint_parsing_and_builder() {
    assert(silly::parse_compression_hint("auto") == silly::CompressionHint.Auto);
    assert(silly::parse_compression_hint("Auto") == silly::CompressionHint.Auto);
    assert(silly::parse_compression_hint("off") == silly::CompressionHint.Disable);
    assert(silly::parse_compression_hint("  OFF \t") == silly::CompressionHint.Disable);
    assert(silly::parse_compression_hint("on") == silly::CompressionHint.Enable);
    assert(silly::parse_compression_hint(" ON ") == silly::CompressionHint.Enable);
    assert(silly::parse_compression_hint("gzip") == silly::CompressionHint.EnableGzip);
    assert(silly::parse_compression_hint("GZIP") == silly::CompressionHint.EnableGzip);
    assert(silly::parse_compression_hint("br") == silly::CompressionHint.EnableBrotli);
    assert(silly::parse_compression_hint(" BR ") == silly::CompressionHint.EnableBrotli);
    assert(silly::parse_compression_hint("zstd") == silly::CompressionHint.EnableZstd);
    assert(silly::parse_compression_hint("ZSTD") == silly::CompressionHint.EnableZstd);
    assert(silly::parse_compression_hint("") == silly::CompressionHint.Auto);
    assert(silly::parse_compression_hint("   ") == silly::CompressionHint.Auto);
    assert(silly::parse_compression_hint("deflate") == silly::CompressionHint.Auto);
    assert(silly::parse_compression_hint("bogus") == silly::CompressionHint.Auto);

    assert(silly::compression_hint_token(silly::CompressionHint.Auto) == "auto");
    assert(silly::compression_hint_token(silly::CompressionHint.Disable) == "off");
    assert(silly::compression_hint_token(silly::CompressionHint.Enable) == "on");
    assert(silly::compression_hint_token(silly::CompressionHint.EnableGzip) == "gzip");
    assert(silly::compression_hint_token(silly::CompressionHint.EnableBrotli) == "br");
    assert(silly::compression_hint_token(silly::CompressionHint.EnableZstd) == "zstd");

    let c_all = silly::compression_codecs(6, 4, 3, 256);
    assert(silly::valid_compression_options(c_all));
    assert(c_all.enabled);
    assert(c_all.gzip);
    assert(c_all.gzip_quality == 6);
    assert(c_all.brotli);
    assert(c_all.brotli_quality == 4);
    assert(c_all.zstd);
    assert(c_all.zstd_quality == 3);
    assert(c_all.min_size == 256);

    let c_off = silly::compression_codecs(-1, -1, -1);
    assert(silly::valid_compression_options(c_off));
    assert(!c_off.enabled);
    assert(!c_off.gzip);
    assert(!c_off.brotli);
    assert(!c_off.zstd);

    let c_bad = silly::compression_codecs(10, -1, -1);
    assert(!silly::valid_compression_options(c_bad));
}

fn test_tie_break_and_q_values() {
    let opts = silly::compression_on();
    let pref_all = silly::parse_accept_encoding("gzip, zstd, br", true);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Brotli);

    let pref_zg = silly::parse_accept_encoding("gzip, zstd", true);
    assert_codec(
        silly::negotiate_compression_codec(pref_zg, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Zstd);

    let pref_q = silly::parse_accept_encoding("gzip;q=1.0, br;q=0.5, zstd;q=0.8", true);
    assert_codec(
        silly::negotiate_compression_codec(pref_q, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Gzip);

    let pref_q0 = silly::parse_accept_encoding("br;q=0, zstd;q=0, gzip;q=0.5", true);
    assert_codec(
        silly::negotiate_compression_codec(pref_q0, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Gzip);

    let pref_wild = silly::parse_accept_encoding("*", true);
    assert_codec(
        silly::negotiate_compression_codec(pref_wild, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Brotli);

    let pref_wild0 = silly::parse_accept_encoding("*;q=0", true);
    assert_codec(
        silly::negotiate_compression_codec(pref_wild0, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Identity);

    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.Disable),
        silly::CompressionCodec.Identity);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.Enable),
        silly::CompressionCodec.Brotli);
    assert_codec(
        silly::negotiate_compression_codec(
        pref_all, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.EnableGzip),
        silly::CompressionCodec.Gzip);
    assert_codec(
        silly::negotiate_compression_codec(
        pref_all, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.EnableZstd),
        silly::CompressionCodec.Zstd);
    assert_codec(
        silly::negotiate_compression_codec(
        pref_all, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.EnableBrotli),
        silly::CompressionCodec.Brotli);

    let pref_gzip_only = silly::parse_accept_encoding("gzip", true);
    assert_codec(
        silly::negotiate_compression_codec(
        pref_gzip_only, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.EnableBrotli),
        silly::CompressionCodec.Identity);
    assert_codec(
        silly::negotiate_compression_codec(
        pref_q0, opts, silly::SIDECAR_ALL, false, silly::CompressionHint.EnableBrotli),
        silly::CompressionCodec.Identity);
    assert_codec(
        silly::negotiate_compression_codec(
        pref_all, silly::compression_gzip_only(), silly::SIDECAR_ALL, false, silly::CompressionHint.EnableBrotli),
        silly::CompressionCodec.Identity);
}

fn test_availability_and_disabled() {
    let opts = silly::compression_on();
    let pref_all = silly::parse_accept_encoding("gzip, zstd, br", true);

    assert_codec(
        silly::negotiate_compression_codec(pref_all, silly::compression_off(), silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Identity);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_GZIP | silly::SIDECAR_ZSTD, false),
        silly::CompressionCodec.Zstd);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_GZIP, false),
        silly::CompressionCodec.Gzip);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_NONE, false),
        silly::CompressionCodec.Identity);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, silly::compression_gzip_only(), silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Gzip);
    assert_codec(
        silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, true),
        silly::CompressionCodec.Identity);

    let invalid_pref = silly::parse_accept_encoding("br;bad=1", true);
    assert_codec(
        silly::negotiate_compression_codec(invalid_pref, opts, silly::SIDECAR_ALL, false),
        silly::CompressionCodec.Identity);
}

fn test_multi_header_and_overflow() {
    let opts = silly::compression_on();
    let headers: silly::HeaderView[3] = [
        silly::HeaderView {
            name: "Host",
            value: "example.com",
        },
        silly::HeaderView {
            name: "Accept-Encoding",
            value: "gzip;q=0.5",
        },
        silly::HeaderView {
            name: "accept-encoding",
            value: "br;q=0.8",
        },
    ];
    let res = silly::parse_request_accept_encoding(headers);
    assert(!res.overflow);
    assert(res.pref.valid);
    assert_codec(
        silly::negotiate_compression_codec(res.pref, opts, silly::SIDECAR_ALL, res.overflow),
        silly::CompressionCodec.Brotli);

    var big: u8[4097];
    for i in 4097 {
        big[i] = 'a';
    }
    let big_headers: silly::HeaderView[1] = [
        silly::HeaderView {
            name: "Accept-Encoding",
            value: big[..4097],
        },
    ];
    let big_res = silly::parse_request_accept_encoding(big_headers);
    assert(big_res.overflow);
    assert(!big_res.pref.valid);
    assert_codec(
        silly::negotiate_compression_codec(big_res.pref, opts, silly::SIDECAR_ALL, big_res.overflow),
        silly::CompressionCodec.Identity);
}

fn test_router_compression_scope_inheritance() {
    var entries: silly::RouteEntry<i32>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i32> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    r.compress(silly::compression_on());
    r.server_timing(silly::ServerTiming.On);
    r.host("api.example.com") {
        api =>
            api.compress_minimum_size(512);
        api.scope("/raw") {
            raw =>
                raw.compress(silly::compression_off());
            raw.get("/data", 1);
        };
        api.scope("/api") {
            sub =>
                sub.get("/users", 2);
        };
    };
    r.host("other.example.com") {
        other =>
            other.get("/api", 3);
    };
    let plan = r.prepare();
    assert(r.issue.error == silly::RouteError.None);
    assert((plan.status_modules & silly::ROUTE_COMPRESSION_ENABLED_BIT) != 0);
    assert(silly::driver_compression_enabled(plan));

    let scope_api: i64 = 1;
    let scope_other: i64 = 2;

    let p_raw = silly::selected_compression_policy(plan, scope_api, "/raw/data");
    assert(!p_raw.enabled);

    let p_api = silly::selected_compression_policy(plan, scope_api, "/api/users");
    assert(p_api.enabled);
    assert(p_api.gzip);
    assert(p_api.min_size == 512);

    let p_other = silly::selected_compression_policy(plan, scope_other, "/api");
    assert(p_other.enabled);
    assert(p_other.min_size == 100);
}

fn test_router_compression_invalid_options() {
    var entries1: silly::RouteEntry<i32>[>..] = [];
    var segments1: silly::RouteSegment[>..] = [];
    var bytes1: u8[>..] = [];
    var r1 = silly::Router<i32> {
        entries: entries1,
        segments: segments1,
        bytes: bytes1,
        ..
    };
    r1.compress(silly::CompressionOptions {
        enabled: true,
        gzip: true,
        gzip_quality: 10,
    });
    assert(r1.issue.error == silly::RouteError.InvalidPolicy);

    var entries2: silly::RouteEntry<i32>[>..] = [];
    var segments2: silly::RouteSegment[>..] = [];
    var bytes2: u8[>..] = [];
    var r2 = silly::Router<i32> {
        entries: entries2,
        segments: segments2,
        bytes: bytes2,
        ..
    };
    r2.compress_minimum_size(-1);
    assert(r2.issue.error == silly::RouteError.InvalidPolicy);
}

fn test_router_compression_disabled_bitmask() {
    var entries: silly::RouteEntry<i32>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i32> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    r.get("/hello", 1);
    let plan = r.prepare();
    assert((plan.status_modules & silly::ROUTE_COMPRESSION_ENABLED_BIT) == 0);
    assert(!silly::driver_compression_enabled(plan));
    let p = silly::driver_compression_policy(plan, 0, "/hello");
    assert(!p.enabled);

    var ns = silly::NoState {
    };
    assert(!silly::driver_compression_enabled(ns));
    let p_ns = silly::driver_compression_policy(ns, 0, "/hello");
    assert(!p_ns.enabled);
}

fn test_native_codec_ffi_roundtrip() {
    assert(silly::compression_codec_available(silly::CompressionCodec.Gzip));
    assert(silly::compression_codec_available(silly::CompressionCodec.Zstd));
    assert(silly::compression_codec_available(silly::CompressionCodec.Brotli));
    assert(silly::runtime_available_codec_mask() == 7);

    let payload = "hello compression world! hello compression world! hello compression world!";
    var out_buf: u8[256] = [0; 256];

    let gz_len = silly::compress_oneshot(silly::CompressionCodec.Gzip, 1, payload, out_buf);
    assert(gz_len > 0);
    let zs_len = silly::compress_oneshot(silly::CompressionCodec.Zstd, 3, payload, out_buf);
    assert(zs_len > 0);
    let br_len = silly::compress_oneshot(silly::CompressionCodec.Brotli, 1, payload, out_buf);
    assert(br_len > 0);

    let h = silly::compress_stream_open(silly::CompressionCodec.Gzip, 1);
    assert(h > 0);
    assert(silly::compress_active_slots() == 1);
    var consumed: i64 = 0;
    var produced: i64 = 0;
    let rc = silly::compress_stream_step(h, payload, out_buf, silly::COMPRESS_FLUSH_FINISH, consumed, produced);
    assert(rc == silly::COMPRESS_STEP_DONE);
    assert(consumed == payload.len);
    assert(produced > 0);
    silly::compress_stream_close(h);
    assert(silly::compress_active_slots() == 0);
}

fn main() {
    test_option_validation();
    test_compression_hint_parsing_and_builder();
    test_tie_break_and_q_values();
    test_availability_and_disabled();
    test_multi_header_and_overflow();
    test_eligibility_predicates();
    test_extract_and_strip_compression_hints();
    test_hint_eligibility_and_metadata_hardening();
    test_apply_compression_headers_and_trailers();
    test_apply_compression_headers_limits();
    test_router_compression_scope_inheritance();
    test_router_compression_invalid_options();
    test_router_compression_disabled_bitmask();
    test_native_codec_ffi_roundtrip();
    test_maybe_compress_buffered_response();
    test_stream_compressor_state_machine();
}
