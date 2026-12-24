import silly from "../../..";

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

fn make_preparing_response(
    limits: silly::Limits,
    fields: silly::HeaderField[>..]&,
    bytes: u8[>..]&,
    out: u8[>..]&,
) -> silly::Response {
    return silly::Response {
        limits: limits,
        header_fields: fields,
        header_bytes: bytes,
        output: out,
        phase: silly::ResponsePhase.Preparing,
        status: 200,
    };
}

fn test_eligibility_status_and_method() {
    assert(!silly::compression_status_method_eligible(200, "HEAD"));
    assert(!silly::compression_status_method_eligible(200, "CONNECT"));
    assert(silly::compression_status_method_eligible(302, "CONNECT"));
    assert(!silly::compression_status_method_eligible(199, "GET"));
    assert(!silly::compression_status_method_eligible(204, "GET"));
    assert(!silly::compression_status_method_eligible(205, "GET"));
    assert(!silly::compression_status_method_eligible(206, "GET"));
    assert(!silly::compression_status_method_eligible(304, "GET"));
    assert(silly::compression_status_method_eligible(200, "GET"));
}

fn test_eligibility_status_and_basic() {

    let opts = silly::compression_on();
    let req_ae: silly::HeaderView[1] = [
        silly::HeaderView {
            name: "Accept-Encoding",
            value: "gzip, br",
        },
    ];
    let req_range: silly::HeaderView[2] = [
        silly::HeaderView {
            name: "Accept-Encoding",
            value: "gzip",
        },
        silly::HeaderView {
            name: "Range",
            value: "bytes=0-10",
        },
    ];

    let limits = silly::Limits {
    };
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = make_preparing_response(limits, fields, bytes, out);

    let ctx_base = silly::CompressionEligibilityContext {
        status: 200,
        method: "GET",
        mime_known: true,
        mime_compressible: true,
        known_length: 200,
        available_mask: silly::SIDECAR_ALL,
    };
    let d_disabled = silly::evaluate_compression_eligibility(
        silly::compression_off(), ctx_base, req_ae, resp);
    assert(!d_disabled.eligible);

    let ctx_no_ct = silly::CompressionEligibilityContext {
        status: 200,
        method: "GET",
        mime_known: false,
        mime_compressible: false,
        known_length: 200,
        available_mask: silly::SIDECAR_ALL,
    };
    let d_no_ct = silly::evaluate_compression_eligibility(opts, ctx_no_ct, req_ae, resp);
    assert(!d_no_ct.eligible);

    assert(silly::add_header(resp, "Content-Type", "image/png") == silly::ResponseError.None);
    let d_png = silly::evaluate_compression_eligibility(opts, ctx_no_ct, req_ae, resp);
    assert(!d_png.eligible);

    let d_override = silly::evaluate_compression_eligibility(opts, ctx_base, req_ae, resp);
    assert(d_override.eligible);
    assert(d_override.codec == silly::CompressionCodec.Brotli);

    let d_range = silly::evaluate_compression_eligibility(opts, ctx_base, req_range, resp);
    assert(!d_range.eligible);
    test_eligibility_size_and_transform(opts, ctx_base, req_ae, resp);
}

fn test_eligibility_size_and_transform(
    opts: silly::CompressionOptions,
    ctx_base: silly::CompressionEligibilityContext,
    req_ae: const silly::HeaderView[:],
    resp: silly::Response&,
) {
    let ctx_small = silly::CompressionEligibilityContext {
        status: 200,
        method: "GET",
        mime_known: true,
        mime_compressible: true,
        known_length: 99,
        available_mask: silly::SIDECAR_ALL,
    };
    let d_small = silly::evaluate_compression_eligibility(opts, ctx_small, req_ae, resp);
    assert(!d_small.eligible);

    let ctx_unk = silly::CompressionEligibilityContext {
        status: 200,
        method: "GET",
        mime_known: true,
        mime_compressible: true,
        known_length: -1,
        available_mask: silly::SIDECAR_ALL,
    };
    let d_unknown = silly::evaluate_compression_eligibility(opts, ctx_unk, req_ae, resp);
    assert(d_unknown.eligible);

    assert(silly::add_header(resp, "Cache-Control", "public, No-Transform") == silly::ResponseError.None);
    let d_nt = silly::evaluate_compression_eligibility(opts, ctx_base, req_ae, resp);
    assert(!d_nt.eligible);
}

fn test_eligibility_predicates() {
    test_eligibility_status_and_method();
    test_eligibility_status_and_basic();

    let opts = silly::compression_on();
    let req_ae: silly::HeaderView[1] = [
        silly::HeaderView {
            name: "Accept-Encoding",
            value: "gzip, br",
        },
    ];
    let limits = silly::Limits {
    };

    let ctx = silly::CompressionEligibilityContext {
        status: 200,
        method: "GET",
        mime_known: false,
        mime_compressible: false,
        known_length: 200,
        available_mask: silly::SIDECAR_ALL,
    };

    var fields_ce: silly::HeaderField[>..] = [];
    var bytes_ce: u8[>..] = [];
    var out_ce: u8[>..] = [];
    var resp_ce = make_preparing_response(limits, fields_ce, bytes_ce, out_ce);
    assert(silly::add_header(resp_ce, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(resp_ce, "Content-Encoding", "gzip") == silly::ResponseError.None);
    let d_ce = silly::evaluate_compression_eligibility(opts, ctx, req_ae, resp_ce);
    assert(!d_ce.eligible);

    var fields_cr: silly::HeaderField[>..] = [];
    var bytes_cr: u8[>..] = [];
    var out_cr: u8[>..] = [];
    var resp_cr = make_preparing_response(limits, fields_cr, bytes_cr, out_cr);
    assert(silly::add_header(resp_cr, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(resp_cr, "Content-Range", "bytes 0-10/20") == silly::ResponseError.None);
    let d_cr = silly::evaluate_compression_eligibility(opts, ctx, req_ae, resp_cr);
    assert(!d_cr.eligible);
}

fn test_apply_compression_headers_and_trailers() {
    let limits = silly::Limits {
    };
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = make_preparing_response(limits, fields, bytes, out);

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

    test_apply_compression_vary_cases(limits);
}

fn test_apply_compression_vary_cases(limits: silly::Limits) {
    var fields2: silly::HeaderField[>..] = [];
    var bytes2: u8[>..] = [];
    var out2: u8[>..] = [];
    var resp2 = make_preparing_response(limits, fields2, bytes2, out2);
    assert(silly::add_header(resp2, "ETag", "W/\"v1\"") == silly::ResponseError.None);
    assert(silly::apply_compression_headers(resp2, silly::CompressionCodec.Brotli) == silly::ResponseError.None);
    assert(find_head_header(resp2, "Content-Encoding") == "br");
    assert(find_head_header(resp2, "Vary") == "Accept-Encoding");
    assert(find_head_header(resp2, "ETag") == "W/\"v1\"");

    var fields3: silly::HeaderField[>..] = [];
    var bytes3: u8[>..] = [];
    var out3: u8[>..] = [];
    var resp3 = make_preparing_response(limits, fields3, bytes3, out3);
    assert(silly::add_header(resp3, "Vary", "accept-encoding") == silly::ResponseError.None);
    assert(silly::apply_compression_headers(resp3, silly::CompressionCodec.Zstd) == silly::ResponseError.None);
    assert(find_head_header(resp3, "Vary") == "accept-encoding");

    var fields4: silly::HeaderField[>..] = [];
    var bytes4: u8[>..] = [];
    var out4: u8[>..] = [];
    var resp4 = make_preparing_response(limits, fields4, bytes4, out4);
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
    var resp = make_preparing_response(limits, fields, bytes, out);
    assert(silly::add_header(resp, "Content-Type", "text/plain") == silly::ResponseError.None);
    let err_cnt = silly::apply_compression_headers(resp, silly::CompressionCodec.Gzip);
    assert(err_cnt == silly::ResponseError.HeaderCountLimit);
    assert(resp.header_fields.len == 1);

    var limits_bytes = silly::Limits {
        header_count_max: 16,
        header_bytes_max: 30,
        header_line_bytes_max: 1024,
    };
    var fields_b: silly::HeaderField[>..] = [];
    var bytes_b: u8[>..] = [];
    var out_b: u8[>..] = [];
    var resp_b = make_preparing_response(limits_bytes, fields_b, bytes_b, out_b);
    assert(silly::add_header(resp_b, "Content-Type", "text/plain") == silly::ResponseError.None);
    let err_bytes = silly::apply_compression_headers(resp_b, silly::CompressionCodec.Gzip);
    assert(err_bytes == silly::ResponseError.HeaderBytesLimit);
    assert(resp_b.header_fields.len == 1);

    var limits_line = silly::Limits {
        header_count_max: 16,
        header_bytes_max: 4096,
        header_line_bytes_max: 20,
    };
    var fields_l: silly::HeaderField[>..] = [];
    var bytes_l: u8[>..] = [];
    var out_l: u8[>..] = [];
    var resp_l = make_preparing_response(limits_line, fields_l, bytes_l, out_l);
    assert(silly::add_header(resp_l, "Vary", "Origin") == silly::ResponseError.None);
    let err_line = silly::apply_compression_headers(resp_l, silly::CompressionCodec.Gzip);
    assert(err_line == silly::ResponseError.HeaderBytesLimit);
    assert(resp_l.header_fields.len == 1);
    assert(find_head_header(resp_l, "Vary") == "Origin");
}

fn test_extract_and_strip_compression_hints() {
    let limits = silly::Limits {
    };
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = make_preparing_response(limits, fields, bytes, out);

    assert(silly::add_header(resp, "Content-Type", "text/plain") == silly::ResponseError.None);
    let h0, c0 = silly::extract_compression_hint(resp);
    assert(h0 == silly::CompressionHint.Auto);
    assert(c0 == 0);
    silly::strip_compression_hints(resp);
    assert(resp.header_fields.len == 1);

    assert(silly::set_compression_hint(resp, silly::CompressionHint.Enable) == silly::ResponseError.None);
    assert(silly::add_header(resp, "x-compress-hint", " off ") == silly::ResponseError.None);
    assert(silly::add_trailer(resp, "X-Compress-Hint", "gzip") == silly::ResponseError.None);
    assert(silly::add_trailer(resp, "X-Checksum", "ok") == silly::ResponseError.None);

    let h1, c1 = silly::extract_compression_hint(resp);
    assert(h1 == silly::CompressionHint.Disable);
    assert(c1 == 2);

    assert(silly::add_header(resp, "X-Compress-Hint", "BR") == silly::ResponseError.None);
    let h2, c2 = silly::extract_compression_hint(resp);
    assert(h2 == silly::CompressionHint.EnableBrotli);
    assert(c2 == 3);

    silly::strip_compression_hints(resp);
    assert(!silly::response_has_header(resp, "X-Compress-Hint"));
    assert(silly::response_head_count(resp) == 1);
    assert(find_head_header(resp, "Content-Type") == "text/plain");
    assert(resp.trailer_count == 2);
    let tr0 = resp.header_fields[1];
    let tr1 = resp.header_fields[2];
    assert(resp.header_bytes[tr0.name_start..tr0.name_start + tr0.name_bytes] == "X-Compress-Hint");
    assert(resp.header_bytes[tr1.name_start..tr1.name_start + tr1.name_bytes] == "X-Checksum");
}
