import quill from "../../../vendors/quill";
import silly from "../../..";
import std;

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

fn test_tie_break_and_q_values() {
    let opts = silly::compression_on();
    let pref_all = silly::parse_accept_encoding("gzip, zstd, br", true);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Brotli);

    let pref_zg = silly::parse_accept_encoding("gzip, zstd", true);
    assert_codec(silly::negotiate_compression_codec(pref_zg, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Zstd);

    let pref_q = silly::parse_accept_encoding("gzip;q=1.0, br;q=0.5, zstd;q=0.8", true);
    assert_codec(silly::negotiate_compression_codec(pref_q, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Gzip);

    let pref_q0 = silly::parse_accept_encoding("br;q=0, zstd;q=0, gzip;q=0.5", true);
    assert_codec(silly::negotiate_compression_codec(pref_q0, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Gzip);

    let pref_wild = silly::parse_accept_encoding("*", true);
    assert_codec(silly::negotiate_compression_codec(pref_wild, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Brotli);

    let pref_wild0 = silly::parse_accept_encoding("*;q=0", true);
    assert_codec(silly::negotiate_compression_codec(pref_wild0, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Identity);
}

fn test_availability_and_disabled() {
    let opts = silly::compression_on();
    let pref_all = silly::parse_accept_encoding("gzip, zstd, br", true);

    assert_codec(silly::negotiate_compression_codec(pref_all, silly::compression_off(), silly::SIDECAR_ALL, false), silly::CompressionCodec.Identity);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_GZIP | silly::SIDECAR_ZSTD, false), silly::CompressionCodec.Zstd);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_GZIP, false), silly::CompressionCodec.Gzip);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_NONE, false), silly::CompressionCodec.Identity);
    assert_codec(silly::negotiate_compression_codec(pref_all, silly::compression_gzip_only(), silly::SIDECAR_ALL, false), silly::CompressionCodec.Gzip);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, true), silly::CompressionCodec.Identity);

    let invalid_pref = silly::parse_accept_encoding("br;bad=1", true);
    assert_codec(silly::negotiate_compression_codec(invalid_pref, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Identity);
}

fn test_multi_header_and_overflow() {
    let opts = silly::compression_on();
    let headers: silly::HeaderView[3] = [
        silly::HeaderView { name: "Host", value: "example.com" },
        silly::HeaderView { name: "Accept-Encoding", value: "gzip;q=0.5" },
        silly::HeaderView { name: "accept-encoding", value: "br;q=0.8" },
    ];
    let res = silly::parse_request_accept_encoding(headers);
    assert(!res.overflow);
    assert(res.pref.valid);
    assert_codec(silly::negotiate_compression_codec(res.pref, opts, silly::SIDECAR_ALL, res.overflow), silly::CompressionCodec.Brotli);

    var big: u8[4097];
    for i in 4097 {
        big[i] = 'a';
    }
    let big_headers: silly::HeaderView[1] = [
        silly::HeaderView { name: "Accept-Encoding", value: big[..4097] },
    ];
    let big_res = silly::parse_request_accept_encoding(big_headers);
    assert(big_res.overflow);
    assert(!big_res.pref.valid);
    assert_codec(silly::negotiate_compression_codec(big_res.pref, opts, silly::SIDECAR_ALL, big_res.overflow), silly::CompressionCodec.Identity);
}

fn find_head_header(resp: silly::Response&, name: const u8[:]) -> const u8[:] {
    let head = silly::response_head_count(resp);
    for i in head {
        let f = resp.header_fields[i];
        let n = resp.header_bytes[f.name_start..f.name_start + f.name_bytes];
        if silly::header_name_equal(n, name) {
            return resp.header_bytes[f.value_start..f.value_start + f.value_bytes];
        }
    }
    return "";
}

fn test_eligibility_predicates() {
    assert(!silly::compression_status_method_eligible(200, "HEAD"));
    assert(!silly::compression_status_method_eligible(200, "CONNECT"));
    assert(silly::compression_status_method_eligible(302, "CONNECT"));
    assert(!silly::compression_status_method_eligible(199, "GET"));
    assert(!silly::compression_status_method_eligible(204, "GET"));
    assert(!silly::compression_status_method_eligible(205, "GET"));
    assert(!silly::compression_status_method_eligible(206, "GET"));
    assert(!silly::compression_status_method_eligible(304, "GET"));
    assert(silly::compression_status_method_eligible(200, "GET"));

    let opts = silly::compression_on();
    let req_ae: silly::HeaderView[1] = [
        silly::HeaderView { name: "Accept-Encoding", value: "gzip, br" },
    ];
    let req_range: silly::HeaderView[2] = [
        silly::HeaderView { name: "Accept-Encoding", value: "gzip" },
        silly::HeaderView { name: "Range", value: "bytes=0-10" },
    ];

    let limits = silly::Limits {};
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: limits,
        header_fields: fields,
        header_bytes: bytes,
        output: out,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };

    // opts.enabled == false -> ineligible
    let d_disabled = silly::evaluate_compression_eligibility(silly::compression_off(), 200, "GET", req_ae, resp, true, true, 200, silly::SIDECAR_ALL);
    assert(!d_disabled.eligible);

    // Missing Content-Type -> ineligible
    let d_no_ct = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp, false, false, 200, silly::SIDECAR_ALL);
    assert(!d_no_ct.eligible);

    // Non-compressible Content-Type -> ineligible
    assert(silly::add_header(resp, "Content-Type", "image/png") == silly::ResponseError.None);
    let d_png = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp, false, false, 200, silly::SIDECAR_ALL);
    assert(!d_png.eligible);

    // mime_known=true overrides Content-Type
    let d_override = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp, true, true, 200, silly::SIDECAR_ALL);
    assert(d_override.eligible);
    assert_codec(d_override.codec, silly::CompressionCodec.Brotli);

    // Range request -> ineligible
    let d_range = silly::evaluate_compression_eligibility(opts, 200, "GET", req_range, resp, true, true, 200, silly::SIDECAR_ALL);
    assert(!d_range.eligible);

    // Small known_length < min_size (100) -> ineligible; -1 (unknown) -> eligible
    let d_small = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp, true, true, 99, silly::SIDECAR_ALL);
    assert(!d_small.eligible);
    let d_unknown = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp, true, true, -1, silly::SIDECAR_ALL);
    assert(d_unknown.eligible);

    // Cache-Control: public, no-transform -> ineligible
    assert(silly::add_header(resp, "Cache-Control", "public, No-Transform") == silly::ResponseError.None);
    let d_nt = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp, true, true, 200, silly::SIDECAR_ALL);
    assert(!d_nt.eligible);

    // Content-Encoding already set -> ineligible
    var fields_ce: silly::HeaderField[>..] = [];
    var bytes_ce: u8[>..] = [];
    var out_ce: u8[>..] = [];
    var resp_ce = silly::Response {
        limits: limits,
        header_fields: fields_ce,
        header_bytes: bytes_ce,
        output: out_ce,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp_ce, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(resp_ce, "Content-Encoding", "gzip") == silly::ResponseError.None);
    let d_ce = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp_ce, false, false, 200, silly::SIDECAR_ALL);
    assert(!d_ce.eligible);

    // Content-Range set -> ineligible
    var fields_cr: silly::HeaderField[>..] = [];
    var bytes_cr: u8[>..] = [];
    var out_cr: u8[>..] = [];
    var resp_cr = silly::Response {
        limits: limits,
        header_fields: fields_cr,
        header_bytes: bytes_cr,
        output: out_cr,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp_cr, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(resp_cr, "Content-Range", "bytes 0-10/20") == silly::ResponseError.None);
    let d_cr = silly::evaluate_compression_eligibility(opts, 200, "GET", req_ae, resp_cr, false, false, 200, silly::SIDECAR_ALL);
    assert(!d_cr.eligible);
}

fn test_apply_compression_headers_and_trailers() {
    let limits = silly::Limits {};
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: limits,
        header_fields: fields,
        header_bytes: bytes,
        output: out,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };

    assert(silly::add_header(resp, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(resp, "ETag", "\"v1\"") == silly::ResponseError.None);
    assert(silly::add_header(resp, "Accept-Ranges", "bytes") == silly::ResponseError.None);
    assert(silly::add_header(resp, "Vary", "Origin") == silly::ResponseError.None);
    assert(silly::add_trailer(resp, "X-Checksum", "abc") == silly::ResponseError.None);

    assert(silly::apply_compression_headers(resp, silly::CompressionCodec.Gzip) == silly::ResponseError.None);
    assert(find_head_header(resp, "Content-Encoding") == "gzip");
    assert(find_head_header(resp, "Vary") == "Origin, Accept-Encoding");
    assert(find_head_header(resp, "ETag") == "W/\"v1\"");
    assert(!silly::response_has_header(resp, "Accept-Ranges"));
    assert(resp.trailer_count == 1);
    let tr = resp.header_fields[silly::response_head_count(resp)];
    assert(resp.header_bytes[tr.name_start..tr.name_start + tr.name_bytes] == "X-Checksum");

    // Vary absent -> adds Vary: Accept-Encoding; weak ETag W/"v1" unchanged
    var fields2: silly::HeaderField[>..] = [];
    var bytes2: u8[>..] = [];
    var out2: u8[>..] = [];
    var resp2 = silly::Response {
        limits: limits,
        header_fields: fields2,
        header_bytes: bytes2,
        output: out2,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp2, "ETag", "W/\"v1\"") == silly::ResponseError.None);
    assert(silly::apply_compression_headers(resp2, silly::CompressionCodec.Brotli) == silly::ResponseError.None);
    assert(find_head_header(resp2, "Content-Encoding") == "br");
    assert(find_head_header(resp2, "Vary") == "Accept-Encoding");
    assert(find_head_header(resp2, "ETag") == "W/\"v1\"");

    // Vary: accept-encoding (dedup, case-insensitive) unchanged
    var fields3: silly::HeaderField[>..] = [];
    var bytes3: u8[>..] = [];
    var out3: u8[>..] = [];
    var resp3 = silly::Response {
        limits: limits,
        header_fields: fields3,
        header_bytes: bytes3,
        output: out3,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp3, "Vary", "accept-encoding") == silly::ResponseError.None);
    assert(silly::apply_compression_headers(resp3, silly::CompressionCodec.Zstd) == silly::ResponseError.None);
    assert(find_head_header(resp3, "Vary") == "accept-encoding");

    // Vary: * (wildcard) unchanged
    var fields4: silly::HeaderField[>..] = [];
    var bytes4: u8[>..] = [];
    var out4: u8[>..] = [];
    var resp4 = silly::Response {
        limits: limits,
        header_fields: fields4,
        header_bytes: bytes4,
        output: out4,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp4, "Vary", "*") == silly::ResponseError.None);
    assert(silly::apply_compression_headers(resp4, silly::CompressionCodec.Gzip) == silly::ResponseError.None);
    assert(find_head_header(resp4, "Vary") == "*");
}

fn test_apply_compression_headers_limits() {
    var limits = silly::Limits {
        header_count_max: 2,
        header_bytes_max: 4096,
        header_line_bytes_max: 1024,
    };
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: limits,
        header_fields: fields,
        header_bytes: bytes,
        output: out,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp, "Content-Type", "text/plain") == silly::ResponseError.None);
    // Needs +2 fields (Content-Encoding, Vary) -> 3 > 2 -> HeaderCountLimit without mutating
    assert(silly::apply_compression_headers(resp, silly::CompressionCodec.Gzip) == silly::ResponseError.HeaderCountLimit);
    assert(resp.header_fields.len == 1);

    // Total header_bytes_max overflow without mutating
    var limits_bytes = silly::Limits {
        header_count_max: 16,
        header_bytes_max: 30,
        header_line_bytes_max: 1024,
    };
    var fields_b: silly::HeaderField[>..] = [];
    var bytes_b: u8[>..] = [];
    var out_b: u8[>..] = [];
    var resp_b = silly::Response {
        limits: limits_bytes,
        header_fields: fields_b,
        header_bytes: bytes_b,
        output: out_b,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp_b, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::apply_compression_headers(resp_b, silly::CompressionCodec.Gzip) == silly::ResponseError.HeaderBytesLimit);
    assert(resp_b.header_fields.len == 1);

    // header_line_bytes_max overflow without mutating
    var limits_line = silly::Limits {
        header_count_max: 16,
        header_bytes_max: 4096,
        header_line_bytes_max: 20,
    };
    var fields_l: silly::HeaderField[>..] = [];
    var bytes_l: u8[>..] = [];
    var out_l: u8[>..] = [];
    var resp_l = silly::Response {
        limits: limits_line,
        header_fields: fields_l,
        header_bytes: bytes_l,
        output: out_l,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
    assert(silly::add_header(resp_l, "Vary", "Origin") == silly::ResponseError.None);
    // "Vary" (4) + 4 + "Origin, Accept-Encoding" (23) = 31 > 20 -> HeaderBytesLimit without mutating
    assert(silly::apply_compression_headers(resp_l, silly::CompressionCodec.Gzip) == silly::ResponseError.HeaderBytesLimit);
    assert(resp_l.header_fields.len == 1);
    assert(find_head_header(resp_l, "Vary") == "Origin");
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

    // /raw on api.example.com is OFF
    let p_raw = silly::selected_compression_policy(plan, scope_api, "/raw/data");
    assert(!p_raw.enabled);

    // /api on api.example.com inherits Global ON + Host min_size 512
    let p_api = silly::selected_compression_policy(plan, scope_api, "/api/users");
    assert(p_api.enabled);
    assert(p_api.gzip);
    assert(p_api.min_size == 512);

    // other.example.com inherits Global ON + default min_size 100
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

    var ns = silly::NoState {};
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

fn make_buffered_test_response(
    content_type: const u8[:],
    body: u8[>..]& ,
    fields: silly::HeaderField[>..]& ,
    headers: u8[>..]& ,
) -> silly::Response {
    var resp = silly::Response {
        limits: silly::ServerOptions {}.limits,
        header_fields: fields,
        header_bytes: headers,
        output: body,
        phase: silly::ResponsePhase.Prepared,
        status: 200,
        mode: silly::ResponseBodyMode.Buffered,
        ..
    };
    assert(silly::add_header(resp, "Content-Type", content_type) == silly::ResponseError.None);
    return resp;
}

fn test_maybe_compress_buffered_response() {
    var policy = silly::compression_on();
    policy.min_size = 32;
    var entries = [silly::ResponsePolicyEntry {
        scope: 0,
        prefix_bytes: 0,
        compress_declared: true,
        min_size_declared: true,
        compression: policy,
        ..
    }];
    var plan = silly::RoutePlan<i32> {
        status_modules: silly::ROUTE_COMPRESSION_ENABLED_BIT,
        response_policies: entries,
        ..
    };

    var body_bytes: u8[>..] = [];
    let chunk = "compressible payload data for buffered compression test! ";
    for i in 0..4 {
        for j in 0..chunk.len {
            push(body_bytes, chunk[j]);
        }
    }

    var no_state = silly::NoState { .. };
    var req_headers = [silly::HeaderView { name: "Accept-Encoding", value: "gzip, br" }];
    var req = silly::Request {
        method: "GET",
        target: "/hello",
        headers: req_headers,
        ..
    };

    // Disabled driver fast path
    var b0 = copy(body_bytes);
    var f0: silly::HeaderField[>..] = [];
    var h0: u8[>..] = [];
    var resp_disabled = make_buffered_test_response("text/plain", b0, f0, h0);
    assert(silly::maybe_compress_buffered_response(no_state, req, resp_disabled) == silly::ResponseError.None);
    assert(resp_disabled.output.len == body_bytes.len);

    // Eligible buffered response compresses with Brotli (higher priority than gzip)
    var b1 = copy(body_bytes);
    var f1: silly::HeaderField[>..] = [];
    var h1: u8[>..] = [];
    var resp = make_buffered_test_response("text/plain; charset=utf-8", b1, f1, h1);
    assert(silly::add_header(resp, "ETag", "\"abc\"") == silly::ResponseError.None);
    assert(silly::add_header(resp, "Accept-Ranges", "bytes") == silly::ResponseError.None);
    assert(silly::maybe_compress_buffered_response(plan, req, resp) == silly::ResponseError.None);
    assert(resp.output.len < body_bytes.len);
    assert(silly::response_has_header(resp, "Content-Encoding"));
    assert(silly::response_has_header(resp, "Vary"));
    assert(!silly::response_has_header(resp, "Accept-Ranges"));

    // Below min_size stays uncompressed
    var small_bytes: u8[>..] = [];
    let small_str = "tiny";
    for i in 0..small_str.len {
        push(small_bytes, small_str[i]);
    }
    var f2: silly::HeaderField[>..] = [];
    var h2: u8[>..] = [];
    var resp_small = make_buffered_test_response("text/plain", small_bytes, f2, h2);
    assert(silly::maybe_compress_buffered_response(plan, req, resp_small) == silly::ResponseError.None);
    assert(resp_small.output.len == small_bytes.len);
    assert(!silly::response_has_header(resp_small, "Content-Encoding"));

    // Non-compressible MIME stays uncompressed
    var b3 = copy(body_bytes);
    var f3: silly::HeaderField[>..] = [];
    var h3: u8[>..] = [];
    var resp_png = make_buffered_test_response("image/png", b3, f3, h3);
    assert(silly::maybe_compress_buffered_response(plan, req, resp_png) == silly::ResponseError.None);
    assert(resp_png.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_png, "Content-Encoding"));

    // output_bytes_max too small leaves response uncompressed without error
    var b4 = copy(body_bytes);
    var f4: silly::HeaderField[>..] = [];
    var h4: u8[>..] = [];
    var resp_cap = make_buffered_test_response("text/plain", b4, f4, h4);
    resp_cap.limits.output_bytes_max = 8;
    assert(silly::maybe_compress_buffered_response(plan, req, resp_cap) == silly::ResponseError.None);
    assert(resp_cap.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_cap, "Content-Encoding"));

    // Bypass paths: HEAD, 204, Range, Cache-Control: no-transform, already-encoded
    var b_head = copy(body_bytes);
    var fh: silly::HeaderField[>..] = [];
    var hh: u8[>..] = [];
    var resp_head = make_buffered_test_response("text/plain", b_head, fh, hh);
    var req_head = silly::Request {
        method: "HEAD",
        target: "/hello",
        headers: req_headers,
        ..
    };
    assert(silly::maybe_compress_buffered_response(plan, req_head, resp_head) == silly::ResponseError.None);
    assert(resp_head.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_head, "Content-Encoding"));

    var b_204 = copy(body_bytes);
    var f204: silly::HeaderField[>..] = [];
    var h204: u8[>..] = [];
    var resp_204 = make_buffered_test_response("text/plain", b_204, f204, h204);
    resp_204.status = 204;
    assert(silly::maybe_compress_buffered_response(plan, req, resp_204) == silly::ResponseError.None);
    assert(resp_204.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_204, "Content-Encoding"));

    var b_rng = copy(body_bytes);
    var frng: silly::HeaderField[>..] = [];
    var hrng: u8[>..] = [];
    var resp_rng = make_buffered_test_response("text/plain", b_rng, frng, hrng);
    var req_rng_headers = [
        silly::HeaderView { name: "Accept-Encoding", value: "gzip, br" },
        silly::HeaderView { name: "Range", value: "bytes=0-10" },
    ];
    var req_rng = silly::Request {
        method: "GET",
        target: "/hello",
        headers: req_rng_headers,
        ..
    };
    assert(silly::maybe_compress_buffered_response(plan, req_rng, resp_rng) == silly::ResponseError.None);
    assert(resp_rng.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_rng, "Content-Encoding"));

    var b_nt = copy(body_bytes);
    var fnt: silly::HeaderField[>..] = [];
    var hnt: u8[>..] = [];
    var resp_nt = make_buffered_test_response("text/plain", b_nt, fnt, hnt);
    assert(silly::add_header(resp_nt, "Cache-Control", "no-transform") == silly::ResponseError.None);
    assert(silly::maybe_compress_buffered_response(plan, req, resp_nt) == silly::ResponseError.None);
    assert(resp_nt.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_nt, "Content-Encoding"));

    var b_enc = copy(body_bytes);
    var fenc: silly::HeaderField[>..] = [];
    var henc: u8[>..] = [];
    var resp_enc = make_buffered_test_response("text/plain", b_enc, fenc, henc);
    assert(silly::add_header(resp_enc, "Content-Encoding", "gzip") == silly::ResponseError.None);
    assert(silly::maybe_compress_buffered_response(plan, req, resp_enc) == silly::ResponseError.None);
    assert(resp_enc.output.len == body_bytes.len);

    // Verify HTTP/1.1 wire head and HTTP/2 HPACK encoding emit exact compressed Content-Length
    var h1_head: u8[>..] = [];
    let h1_plan = silly::prepare_response_head(h1_head, resp, silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "GET",
        ..
    }, 4096);
    assert(h1_plan.error == silly::ResponseError.None);
    assert(h1_plan.body_bytes == resp.output.len);

    var h2_head: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    let h2_plan = silly::h2_encode_response(resp, silly::ResponseWireOptions {
        http_minor: 0,
        request_method: "GET",
        ..
    }, 4096, h2_head);
    assert(h2_plan.error == silly::ResponseError.None);
    assert(h2_plan.body_bytes == resp.output.len);
}

fn test_stream_compressor_state_machine() {
    let base_slots = silly::compress_active_slots();

    var policy = silly::compression_on();
    policy.gzip = true;
    policy.zstd = false;
    policy.brotli = false;
    policy.min_size = 16;
    var entries = [silly::ResponsePolicyEntry {
        scope: 0,
        prefix_bytes: 0,
        compress_declared: true,
        min_size_declared: true,
        compression: policy,
        ..
    }];
    var plan = silly::RoutePlan<i32> {
        status_modules: silly::ROUTE_COMPRESSION_ENABLED_BIT,
        response_policies: entries,
        ..
    };

    var req_headers: silly::HeaderView[>..] = [];
    req_headers.push(silly::HeaderView {
        name: "Accept-Encoding",
        value: "gzip",
    });
    var req = silly::Request {
        method: "GET",
        target: "/stream",
        headers: req_headers,
        ..
    };

    var comp = silly::StreamCompressor {
    };
    silly::arm_stream_compressor(comp, plan, req);
    assert(comp.armed);
    assert(!comp.request_has_range);

    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var body1: u8[>..] = [];
    var resp = make_buffered_test_response("text/plain", body1, fields, hbytes);
    resp.mode = silly::ResponseBodyMode.Stream;

    var wire_opts = silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "GET",
        stream_length: 1024,
        ..
    };
    assert(silly::activate_stream_compressor(comp, resp, wire_opts, false, false) == silly::ResponseError.None);
    assert(comp.active);
    assert(wire_opts.stream_length == -1);
    assert(silly::compress_active_slots() == base_slots + 1);

    // Multi-chunk input + SYNC_FLUSH + tiny drain budget
    let c1 = "hello streaming world ";
    let r1 = silly::step_stream_compressor_input(comp, c1, false);
    assert(r1.ok);
    assert(r1.chunk_fully_consumed);
    comp.out_sent = comp.out_len;

    let c2 = "flush now!";
    let r2 = silly::step_stream_compressor_input(comp, c2, true);
    assert(r2.ok);
    assert(r2.chunk_fully_consumed);
    assert(comp.out_len > 0);
    assert(comp.out_len <= silly::CONTINUATION_CHUNK_BYTES);

    // Tiny drain budget: if out_sent < out_len, stepping again must not overwrite out_buf
    if comp.out_len > 1 {
        comp.out_sent = 1;
        let saved_len = comp.out_len;
        let r_hold = silly::step_stream_compressor_input(comp, "ignored", false);
        assert(r_hold.ok);
        assert(!r_hold.chunk_fully_consumed);
        assert(comp.out_len == saved_len);
        assert(comp.out_sent == 1);
        comp.out_sent = comp.out_len;
    } else {
        comp.out_sent = comp.out_len;
    }

    // Forced MORE_OUTPUT expansion (> 4096B incompressible output)
    var big: u8[>..] = [];
    resize(big, 16384, 0);
    var seed: u32 = 123456789;
    for i in big.len {
        seed = seed * 1664525 + 1013904223;
        big[i] = ((seed >> 16) & 0xFF) as u8;
    }
    var steps: i64 = 0;
    var saw_more_output = false;
    while true {
        let r_big = silly::step_stream_compressor_input(comp, big, true);
        assert(r_big.ok);
        assert(comp.out_len <= silly::CONTINUATION_CHUNK_BYTES);
        if comp.more_output {
            assert(!r_big.chunk_fully_consumed);
            saw_more_output = true;
        }
        comp.out_sent = comp.out_len;
        steps += 1;
        assert(steps < 64);
        if r_big.chunk_fully_consumed {
            break;
        }
    }
    assert(steps > 1);

    // Finish stream
    var fin_steps: i64 = 0;
    while !comp.finished {
        assert(silly::step_stream_compressor_finish(comp));
        assert(comp.out_len <= silly::CONTINUATION_CHUNK_BYTES);
        comp.out_sent = comp.out_len;
        fin_steps += 1;
        assert(fin_steps < 32);
    }

    // Idempotent close + no slot leak
    silly::close_stream_compressor(comp);
    silly::close_stream_compressor(comp);
    assert(!comp.active);
    assert(comp.handle == 0);
    assert(silly::compress_active_slots() == base_slots);

    // Mid-stream close leak check
    var comp2 = silly::StreamCompressor {
    };
    silly::arm_stream_compressor(comp2, plan, req);
    var fields2: silly::HeaderField[>..] = [];
    var hbytes2: u8[>..] = [];
    var body2: u8[>..] = [];
    var resp2 = make_buffered_test_response("text/plain", body2, fields2, hbytes2);
    resp2.mode = silly::ResponseBodyMode.Stream;
    var wire_opts2 = silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "GET",
        stream_length: -1,
        ..
    };
    assert(silly::activate_stream_compressor(comp2, resp2, wire_opts2, false, false) == silly::ResponseError.None);
    assert(silly::compress_active_slots() == base_slots + 1);
    let r_mid = silly::step_stream_compressor_input(comp2, "partial", false);
    assert(r_mid.ok);
    silly::close_stream_compressor(comp2);
    assert(silly::compress_active_slots() == base_slots);
}

fn main() {
    test_option_validation();
    test_tie_break_and_q_values();
    test_availability_and_disabled();
    test_multi_header_and_overflow();
    test_eligibility_predicates();
    test_apply_compression_headers_and_trailers();
    test_apply_compression_headers_limits();
    test_router_compression_scope_inheritance();
    test_router_compression_invalid_options();
    test_router_compression_disabled_bitmask();
    test_native_codec_ffi_roundtrip();
    test_maybe_compress_buffered_response();
    test_stream_compressor_state_machine();
}
