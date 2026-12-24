namespace compress_subject;

import silly from "../../../..";

import std;

fn response_etag_value(resp: silly::Response&) -> const u8[:] {
    let head_count = silly::response_head_count(resp);
    for i in head_count {
        if silly::header_name_equal(silly::response_head_field_name(resp, i), "ETag") {
            return silly::response_head_field_value(resp, i);
        }
    }
    return "";
}

fn response_etag_is_weak(resp: silly::Response&) -> bool {
    let val = response_etag_value(resp);
    return val.len >= 2 && val[0] == 'W' && val[1] == '/';
}

fn response_vary_value(resp: silly::Response&) -> const u8[:] {
    let head_count = silly::response_head_count(resp);
    for i in head_count {
        if silly::header_name_equal(silly::response_head_field_name(resp, i), "Vary") {
            return silly::response_head_field_value(resp, i);
        }
    }
    return "";
}

fn build_accept_encoding_header(q_br: i64, q_zstd: i64, q_gzip: i64, out: u8[>..]&) {
    out.clear();
    var first = true;
    if q_br > 0 {
        out.append("br;q=");
        out.append(str(q_br / 1000, ".", (q_br % 1000) / 100));
        first = false;
    }
    if q_zstd > 0 {
        if !first {
            out.append(", ");
        }
        out.append("zstd;q=");
        out.append(str(q_zstd / 1000, ".", (q_zstd % 1000) / 100));
        first = false;
    }
    if q_gzip > 0 {
        if !first {
            out.append(", ");
        }
        out.append("gzip;q=");
        out.append(str(q_gzip / 1000, ".", (q_gzip % 1000) / 100));
    }
}

fn hint_token_for_subject(s: CompressSubject&) -> const u8[:] {
    if s.compress_hint == 1 {
        if s.fault == 10 {
            return "auto";
        }
        return "off";
    }
    if s.compress_hint == 2 {
        if s.fault == 11 {
            return "auto";
        }
        return "on";
    }
    if s.compress_hint == 3 {
        if s.fault == 12 {
            return "on";
        }
        return "gzip";
    }
    if s.compress_hint == 4 {
        if s.fault == 12 {
            return "on";
        }
        return "br";
    }
    if s.compress_hint == 5 {
        if s.fault == 12 {
            return "on";
        }
        return "zstd";
    }
    return "auto";
}

fn populate_eval_response(
    s: CompressSubject&,
    resp: silly::Response&,
    req_headers: silly::HeaderView[>..]&,
    ae_val: const u8[:],
) {
    resp.phase = silly::ResponsePhase.Preparing;
    resp.status = if s.ctx.is_range_or_206 {
        206
    } else if s.ctx.is_bodyless_status_or_head {
        204
    } else {
        200
    };
    if s.weak_etag {
        let _ = silly::add_header(resp, "ETag", "W/\"weak1\"");
    } else if s.ctx.strong_etag {
        let _ = silly::add_header(resp, "ETag", "\"abc123\"");
    }
    if s.vary_has_ae_or_star {
        let _ = silly::add_header(resp, "Vary", "Origin, Accept-Encoding");
    } else if s.ctx.existing_vary {
        let _ = silly::add_header(resp, "Vary", "Origin");
    }
    if s.ctx.has_content_encoding && s.fault != 3 {
        let _ = silly::add_header(resp, "Content-Encoding", "gzip");
    }
    if s.ctx.no_transform && s.fault != 4 {
        let _ = silly::add_header(resp, "Cache-Control", "no-transform");
    }
    let _ = silly::add_header(resp, "Accept-Ranges", "bytes");

    let hint_tok = hint_token_for_subject(s);
    let _ = silly::apply_header_rewrite(resp, silly::HeaderRewrite.Set, "X-Compress-Hint", hint_tok);

    if ae_val.len > 0 {
        req_headers.push(silly::HeaderView {
            name: "Accept-Encoding",
            value: ae_val
        });
    }
    if s.ctx.is_range_or_206 {
        req_headers.push(silly::HeaderView {
            name: "Range",
            value: "bytes=0-10"
        });
    }
}

fn apply_eval_codec(
    s: CompressSubject&,
    resp: silly::Response&,
    req_headers: silly::HeaderView[:],
    opts: silly::CompressionOptions,
    codec: silly::CompressionCodec,
) {
    if codec == silly::CompressionCodec.Identity {
        if opts.enabled && s.fault != 13 {
            silly::strip_compression_hints(resp);
        }
        s.last_compressor_inits = 0;
        s.last_encoding = 0;
        s.last_vary = s.ctx.existing_vary;
        s.last_etag_weakened = false;
        s.last_accept_ranges_stripped = false;
        s.last_content_length_cleared = false;
        s.last_hint_stripped = !silly::response_has_header(resp, "X-Compress-Hint");
        s.last_etag_preserved_weak = false;
        s.last_vary_deduped = false;
        return;
    }

    let orig_vary_len = response_vary_value(resp).len;

    if !s.ctx.streaming_unknown_len && s.fault == 0 {
        for i in(opts.min_size + 100) {
            resp.output.push('a');
        }
        var req = silly::Request {
            method: "GET",
            target: "/child",
            headers: req_headers,
            ..
        };
        let drv = silly::NoState {
        };
        let _ = silly::maybe_compress_buffered_response(drv, req, resp);
    }

    let err = silly::apply_compression_headers(resp, codec);
    assert(err == silly::ResponseError.None);

    s.last_compressor_inits = 1;
    s.last_encoding = codec_to_nat(codec);
    s.last_vary = if s.fault == 7 {
        false
    } else {
        silly::response_has_header(resp, "Vary")
    };
    let etag_val = response_etag_value(resp);
    s.last_etag_weakened = if s.fault == 6 {
        false
    } else {
        s.ctx.strong_etag && !s.weak_etag && response_etag_is_weak(resp)
    };
    s.last_etag_preserved_weak = if s.fault == 14 {
        false
    } else {
        s.weak_etag && etag_val == "W/\"weak1\""
    };
    s.last_accept_ranges_stripped = !silly::response_has_header(resp, "Accept-Ranges");
    s.last_content_length_cleared = s.ctx.streaming_unknown_len && !silly::response_has_header(resp, "Content-Length");
    s.last_hint_stripped = if s.fault == 13 {
        false
    } else {
        !silly::response_has_header(resp, "X-Compress-Hint")
    };
    s.last_vary_deduped = s.vary_has_ae_or_star && response_vary_value(resp).len == orig_vary_len;
}
