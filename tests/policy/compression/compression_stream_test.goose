import silly from "../../..";

fn make_buffered_test_response(
    content_type: const u8[:],
    body: u8[>..]&,
    fields: silly::HeaderField[>..]&,
    headers: u8[>..]&,
) -> silly::Response {
    var resp = silly::Response {
        limits: silly::ServerOptions {
        }.limits,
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

fn make_test_plan(
    entries: silly::ResponsePolicyEntry[>..]&,
    min_size: i64,
    all_codecs: bool,
) -> silly::RoutePlan<i32> {
    var policy = silly::compression_on();
    policy.gzip = true;
    policy.zstd = all_codecs;
    policy.brotli = all_codecs;
    policy.min_size = min_size;
    entries.push(silly::ResponsePolicyEntry {
        scope: 0,
        prefix_bytes: 0,
        compress_declared: true,
        min_size_declared: true,
        compression: policy,
        ..
    });
    return silly::RoutePlan<i32> {
        status_modules: silly::ROUTE_COMPRESSION_ENABLED_BIT,
        response_policies: entries,
        ..
    };
}

fn test_buffered_compress_and_wire(plan: silly::RoutePlan<i32>&, req: silly::Request&, body_bytes: u8[>..]&) {
    var no_state = silly::NoState {
        ..
    };
    var b0 = copy(body_bytes);
    var f0: silly::HeaderField[>..] = [];
    var h0: u8[>..] = [];
    var resp_disabled = make_buffered_test_response("text/plain", b0, f0, h0);
    assert(silly::maybe_compress_buffered_response(no_state, req, resp_disabled) == silly::ResponseError.None);
    assert(resp_disabled.output.len == body_bytes.len);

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

fn test_buffered_ineligible_cases(plan: silly::RoutePlan<i32>&, req: silly::Request&, body_bytes: u8[>..]&) {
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

    var b3 = copy(body_bytes);
    var f3: silly::HeaderField[>..] = [];
    var h3: u8[>..] = [];
    var resp_png = make_buffered_test_response("image/png", b3, f3, h3);
    assert(silly::maybe_compress_buffered_response(plan, req, resp_png) == silly::ResponseError.None);
    assert(resp_png.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_png, "Content-Encoding"));

    var b4 = copy(body_bytes);
    var f4: silly::HeaderField[>..] = [];
    var h4: u8[>..] = [];
    var resp_cap = make_buffered_test_response("text/plain", b4, f4, h4);
    resp_cap.limits.output_bytes_max = 8;
    assert(silly::maybe_compress_buffered_response(plan, req, resp_cap) == silly::ResponseError.None);
    assert(resp_cap.output.len == body_bytes.len);
    assert(!silly::response_has_header(resp_cap, "Content-Encoding"));
}

fn test_buffered_bypass_paths(
    plan: silly::RoutePlan<i32>&,
    req: silly::Request&,
    req_headers: silly::HeaderView[>..]&,
    body_bytes: u8[>..]&,
) {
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
        silly::HeaderView {
            name: "Accept-Encoding",
            value: "gzip, br",
        },
        silly::HeaderView {
            name: "Range",
            value: "bytes=0-10",
        },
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
}

fn test_maybe_compress_buffered_response() {
    var entries: silly::ResponsePolicyEntry[>..] = [];
    var plan = make_test_plan(entries, 32, true);
    var body_bytes: u8[>..] = [];
    let chunk = "compressible payload data for buffered compression test! ";
    for i in 0..4 {
        for j in 0..chunk.len {
            push(body_bytes, chunk[j]);
        }
    }
    var req_headers: silly::HeaderView[>..] = [];
    req_headers.push(silly::HeaderView {
        name: "Accept-Encoding",
        value: "gzip, br",
    });
    var req = silly::Request {
        method: "GET",
        target: "/hello",
        headers: req_headers,
        ..
    };
    test_buffered_compress_and_wire(plan, req, body_bytes);
    test_buffered_ineligible_cases(plan, req, body_bytes);
    test_buffered_bypass_paths(plan, req, req_headers, body_bytes);
}

fn test_stream_compressor_expansion_and_finish(comp: silly::StreamCompressor&) {
    var big: u8[>..] = [];
    resize(big, 16384, 0);
    var seed: u32 = 123456789;
    for i in big.len {
        seed = seed * 1664525 + 1013904223;
        big[i] = ((seed >> 16) & 0xFF) as u8;
    }
    var steps: i64 = 0;
    while true {
        let r_big = silly::step_stream_compressor_input(comp, big, true);
        assert(r_big.ok);
        assert(comp.out_len <= silly::CONTINUATION_CHUNK_BYTES);
        if comp.more_output {
            assert(!r_big.chunk_fully_consumed);
        }
        comp.out_sent = comp.out_len;
        steps += 1;
        assert(steps < 64);
        if r_big.chunk_fully_consumed {
            break;
        }
    }
    assert(steps > 1);

    var fin_steps: i64 = 0;
    while !comp.finished {
        assert(silly::step_stream_compressor_finish(comp));
        assert(comp.out_len <= silly::CONTINUATION_CHUNK_BYTES);
        comp.out_sent = comp.out_len;
        fin_steps += 1;
        assert(fin_steps < 32);
    }
}

fn test_stream_compressor_state_machine() {
    let base_slots = silly::compress_active_slots();
    var entries: silly::ResponsePolicyEntry[>..] = [];
    var plan = make_test_plan(entries, 16, false);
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

    let r1 = silly::step_stream_compressor_input(comp, "hello streaming world ", false);
    assert(r1.ok);
    assert(r1.chunk_fully_consumed);
    comp.out_sent = comp.out_len;

    let r2 = silly::step_stream_compressor_input(comp, "flush now!", true);
    assert(r2.ok);
    assert(r2.chunk_fully_consumed);
    assert(comp.out_len > 0);
    assert(comp.out_len <= silly::CONTINUATION_CHUNK_BYTES);

    if comp.out_len > 1 {
        comp.out_sent = 1;
        let saved_len = comp.out_len;
        let r_hold = silly::step_stream_compressor_input(comp, "ignored", false);
        assert(r_hold.ok);
        assert(!r_hold.chunk_fully_consumed);
        assert(comp.out_len == saved_len);
        assert(comp.out_sent == 1);
    }
    comp.out_sent = comp.out_len;

    test_stream_compressor_expansion_and_finish(comp);
    silly::close_stream_compressor(comp);
    silly::close_stream_compressor(comp);
    assert(!comp.active);
    assert(comp.handle == 0);
    assert(silly::compress_active_slots() == base_slots);

    test_stream_compressor_mid_close(plan, req, base_slots);
}

fn test_stream_compressor_mid_close(plan: silly::RoutePlan<i32>&, req: silly::Request&, base_slots: i64) {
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
    test_stream_and_buffered_hints(plan, req, base_slots);
}

fn test_stream_and_buffered_hints(plan: silly::RoutePlan<i32>&, req: silly::Request&, base_slots: i64) {
    // Streaming: X-Compress-Hint: off on compressible text/plain skips & strips hint
    var c_off = silly::StreamCompressor {
    };
    silly::arm_stream_compressor(c_off, plan, req);
    var f_off: silly::HeaderField[>..] = [];
    var h_off: u8[>..] = [];
    var b_off: u8[>..] = [];
    var r_off = make_buffered_test_response("text/plain", b_off, f_off, h_off);
    r_off.mode = silly::ResponseBodyMode.Stream;
    assert(silly::set_compression_hint(r_off, silly::CompressionHint.Disable) == silly::ResponseError.None);
    var wo_off = silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "GET",
        stream_length: 1024,
        ..
    };
    assert(silly::activate_stream_compressor(c_off, r_off, wo_off, false, false) == silly::ResponseError.None);
    assert(!c_off.active);
    assert(!silly::response_has_header(r_off, "X-Compress-Hint"));
    assert(!silly::response_has_header(r_off, "Content-Encoding"));

    // Streaming: X-Compress-Hint: gzip on image/png forces gzip & strips hint
    var c_gz = silly::StreamCompressor {
    };
    silly::arm_stream_compressor(c_gz, plan, req);
    var f_gz: silly::HeaderField[>..] = [];
    var h_gz: u8[>..] = [];
    var b_gz: u8[>..] = [];
    var r_gz = make_buffered_test_response("image/png", b_gz, f_gz, h_gz);
    r_gz.mode = silly::ResponseBodyMode.Stream;
    assert(silly::set_compression_hint(r_gz, silly::CompressionHint.EnableGzip) == silly::ResponseError.None);
    var wo_gz = silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "GET",
        stream_length: 1024,
        ..
    };
    assert(silly::activate_stream_compressor(c_gz, r_gz, wo_gz, false, false) == silly::ResponseError.None);
    assert(c_gz.active);
    assert(c_gz.codec == silly::CompressionCodec.Gzip);
    assert(!silly::response_has_header(r_gz, "X-Compress-Hint"));
    silly::close_stream_compressor(c_gz);
    assert(silly::compress_active_slots() == base_slots);

    // Buffered: tiny body on active route still strips X-Compress-Hint
    var f_tiny: silly::HeaderField[>..] = [];
    var h_tiny: u8[>..] = [];
    var b_tiny: u8[>..] = [];
    push(b_tiny, 'x');
    var r_tiny = make_buffered_test_response("text/plain", b_tiny, f_tiny, h_tiny);
    assert(silly::set_compression_hint(r_tiny, silly::CompressionHint.Enable) == silly::ResponseError.None);
    assert(silly::maybe_compress_buffered_response(plan, req, r_tiny) == silly::ResponseError.None);
    assert(!silly::response_has_header(r_tiny, "X-Compress-Hint"));
    assert(!silly::response_has_header(r_tiny, "Content-Encoding"));

    // Buffered: disabled route leaves X-Compress-Hint untouched (zero-scan fast path)
    var ns = silly::NoState {
    };
    var f_dis: silly::HeaderField[>..] = [];
    var h_dis: u8[>..] = [];
    var b_dis: u8[>..] = [];
    push(b_dis, 'x');
    var r_dis = make_buffered_test_response("text/plain", b_dis, f_dis, h_dis);
    assert(silly::set_compression_hint(r_dis, silly::CompressionHint.Enable) == silly::ResponseError.None);
    assert(silly::maybe_compress_buffered_response(ns, req, r_dis) == silly::ResponseError.None);
    assert(silly::response_has_header(r_dis, "X-Compress-Hint"));
}
