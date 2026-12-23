namespace compress_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

const ACTIVE_FAULT: i64 = 0;

struct PolicyState {
    br: bool = true,
    zstd: bool = true,
    gzip: bool = true,
    min_size: i64 = 1024,
}

struct ResponseContext {
    mime_compressible: bool = true,
    has_content_encoding: bool = false,
    no_transform: bool = false,
    is_range_or_206: bool = false,
    is_bodyless_status_or_head: bool = false,
    strong_etag: bool = false,
    existing_vary: bool = false,
    streaming_unknown_len: bool = false,
    below_min_size: bool = false,
}

struct CompressSubject {
    fault: i64 = 0,
    global_p: PolicyState = PolicyState {
    },
    child_p: PolicyState = PolicyState {
    },
    sibling_p: PolicyState = PolicyState {
    },
    ctx: ResponseContext = ResponseContext {
    },

    active_slots: i64 = 0,
    buffered_out_bytes: i64 = 0,
    producer_paused: bool = false,
    stream_comp: silly::StreamCompressor = silly::StreamCompressor {
    },

    last_compressor_inits: i64 = 0,
    last_encoding: i64 = 0,
    last_vary: bool = false,
    last_etag_weakened: bool = false,
    last_accept_ranges_stripped: bool = false,
    last_content_length_cleared: bool = false,
}

fn init_subject(s: CompressSubject&, fault: i64) {
    s = CompressSubject {
        fault: fault,
        ..
    };
}

fn cleanup_subject(s: CompressSubject&) {
    if s.stream_comp.active {
        silly::close_stream_compressor(s.stream_comp);
    }
    assert(silly::silly_compress_active_slots() == 0);
}

fn to_compression_options(p: PolicyState) -> silly::CompressionOptions {
    let any_enabled = p.br || p.zstd || p.gzip;
    return silly::CompressionOptions {
        enabled: any_enabled,
        min_size: p.min_size,
        brotli: p.br,
        zstd: p.zstd,
        gzip: p.gzip,
        brotli_quality: 4,
        zstd_quality: 3,
        gzip_quality: 6,
    };
}

fn codec_to_nat(codec: silly::CompressionCodec) -> i64 {
    match codec {
        Identity => {
            return 0;
        },
        Gzip => {
            return 1;
        },
        Zstd => {
            return 2;
        },
        Brotli => {
            return 3;
        },
    }
}

fn build_encoding_pref(q_br: i64, q_zstd: i64, q_gzip: i64) -> silly::EncodingPreference {
    var pref = silly::EncodingPreference {
    };
    pref.brotli = q_br as i32;
    pref.zstd = q_zstd as i32;
    pref.gzip = q_gzip as i32;
    return pref;
}

fn set_global_policy(s: CompressSubject&, br: bool, zstd: bool, gzip: bool, min_size: i64) -> bool {
    s.global_p = PolicyState {
        br: br,
        zstd: zstd,
        gzip: gzip,
        min_size: min_size
    };
    s.child_p = s.global_p;
    s.sibling_p = s.global_p;
    return true;
}

fn set_child_policy(s: CompressSubject&, br: bool, zstd: bool, gzip: bool, min_size: i64) -> bool {
    s.child_p = PolicyState {
        br: br,
        zstd: zstd,
        gzip: gzip,
        min_size: min_size
    };
    if s.fault == 9 {
        // Fault 9: child_override_leaks_to_sibling
        s.sibling_p = s.child_p;
    }
    return true;
}

fn set_response_context(s: CompressSubject&, ctx: ResponseContext) -> bool {
    s.ctx = ctx;
    return true;
}

fn response_etag_is_weak(resp: silly::Response&) -> bool {
    let head_count = silly::response_head_count(resp);
    for i in head_count {
        if silly::header_name_equal(silly::response_head_field_name(resp, i), "ETag") {
            let val = silly::response_head_field_value(resp, i);
            return val.len >= 2 && val[0] == 'W' && val[1] == '/';
        }
    }
    return false;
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
    if s.ctx.strong_etag {
        let _ = silly::add_header(resp, "ETag", "\"abc123\"");
    }
    if s.ctx.existing_vary {
        let _ = silly::add_header(resp, "Vary", "Origin");
    }
    if s.ctx.has_content_encoding && s.fault != 3 {
        let _ = silly::add_header(resp, "Content-Encoding", "gzip");
    }
    if s.ctx.no_transform && s.fault != 4 {
        let _ = silly::add_header(resp, "Cache-Control", "no-transform");
    }
    let _ = silly::add_header(resp, "Accept-Ranges", "bytes");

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
        s.last_compressor_inits = 0;
        s.last_encoding = 0;
        s.last_vary = s.ctx.existing_vary;
        s.last_etag_weakened = false;
        s.last_accept_ranges_stripped = false;
        s.last_content_length_cleared = false;
        return;
    }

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
    s.last_etag_weakened = if s.fault == 6 {
        false
    } else {
        response_etag_is_weak(resp)
    };
    s.last_accept_ranges_stripped = !silly::response_has_header(resp, "Accept-Ranges");
    s.last_content_length_cleared = s.ctx.streaming_unknown_len && !silly::response_has_header(resp, "Content-Length");
}

fn resolve_child_policy(s: CompressSubject&) -> silly::CompressionOptions {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: router_bytes,
        ..
    };
    router.compress(to_compression_options(s.global_p));
    router.compress_minimum_size(s.global_p.min_size);
    router.get("/sibling", 1);
    router.compress(to_compression_options(s.child_p));
    router.compress_minimum_size(s.child_p.min_size);
    router.get("/child", 2);
    let plan = silly::prepare(router);
    return silly::driver_compression_policy(plan, 0, "/child");
}

fn evaluate_child(s: CompressSubject&, q_br: i64, q_zstd: i64, q_gzip: i64) -> bool {
    let opts = resolve_child_policy(s);

    var header_fields: silly::HeaderField[>..] = [];
    var header_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: header_fields,
        header_bytes: header_bytes,
        output: output,
        ..
    };
    var ae_val: u8[>..] = [];
    build_accept_encoding_header(q_br, q_zstd, q_gzip, ae_val);
    var req_headers: silly::HeaderView[>..] = [];
    populate_eval_response(s, resp, req_headers, ae_val[..]);

    let known_len: i64 = if s.ctx.streaming_unknown_len {
        -1
    } else if s.ctx.below_min_size && s.fault != 2 {
        if opts.min_size > 0 {
            opts.min_size - 1
        } else {
            0
        }
    } else {
        opts.min_size + 100
    };
    let mime_ok = if s.fault == 5 {
        true
    } else {
        s.ctx.mime_compressible
    };

    let elig_ctx = silly::CompressionEligibilityContext {
        status: resp.status,
        method: "GET",
        mime_known: true,
        mime_compressible: mime_ok,
        known_length: known_len,
        available_mask: 7,
    };
    let decision = silly::evaluate_compression_eligibility(opts, elig_ctx, req_headers[..], resp);

    var codec = decision.codec;
    if s.fault == 1 && codec == silly::CompressionCodec.Brotli && q_gzip > 0 && opts.gzip {
        // Fault 1: reverse_codec_order (gzip over br)
        codec = silly::CompressionCodec.Gzip;
    }

    apply_eval_codec(s, resp, req_headers[..], opts, codec);
    return true;
}

fn stream_start(s: CompressSubject&, q_br: i64, q_zstd: i64, q_gzip: i64) -> bool {
    if s.active_slots > 0 {
        return false;
    }
    let opts = to_compression_options(s.child_p);
    let pref = build_encoding_pref(q_br, q_zstd, q_gzip);
    var comp = silly::StreamCompressor {
        armed: opts.enabled,
        policy: opts,
        encodings: pref,
        ..
    };
    var header_fields: silly::HeaderField[>..] = [];
    var header_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: header_fields,
        header_bytes: header_bytes,
        output: output,
        ..
    };
    resp.phase = silly::ResponsePhase.Preparing;
    resp.status = 200;
    let err = silly::activate_stream_compressor_with(comp, resp, "GET", -1, true, true);
    assert(err == silly::ResponseError.None);
    if !comp.active {
        return false;
    }
    s.stream_comp = comp;
    s.active_slots = silly::silly_compress_active_slots();
    s.buffered_out_bytes = 0;
    s.producer_paused = false;
    s.last_compressor_inits = 1;
    s.last_encoding = codec_to_nat(comp.codec);
    return true;
}

fn stream_produce(s: CompressSubject&, bytes: i64) -> bool {
    if s.active_slots == 0 || s.producer_paused {
        return false;
    }
    if s.buffered_out_bytes + bytes > 4096 {
        return false;
    }
    var chunk: u8[>..] = [];
    for i in bytes {
        chunk.push('x');
    }
    let _ = silly::step_stream_compressor_input(s.stream_comp, chunk[..], false);
    s.buffered_out_bytes = s.buffered_out_bytes + bytes;
    if s.buffered_out_bytes >= 4096 {
        s.producer_paused = true;
    }
    return true;
}

fn stream_drain(s: CompressSubject&, bytes: i64) -> bool {
    if s.active_slots == 0 {
        return false;
    }
    if bytes > s.buffered_out_bytes {
        s.buffered_out_bytes = 0;
    } else {
        s.buffered_out_bytes = s.buffered_out_bytes - bytes;
    }
    if s.buffered_out_bytes < 4096 {
        s.producer_paused = false;
    }
    return true;
}

fn stream_finish(s: CompressSubject&) -> bool {
    if s.active_slots == 0 {
        return false;
    }
    let _ = silly::step_stream_compressor_finish(s.stream_comp);
    silly::close_stream_compressor(s.stream_comp);
    assert(silly::silly_compress_active_slots() == 0);
    s.active_slots = 0;
    s.buffered_out_bytes = 0;
    s.producer_paused = false;
    return true;
}

fn stream_cancel(s: CompressSubject&) -> bool {
    if s.active_slots == 0 {
        return false;
    }
    if s.fault != 8 {
        silly::close_stream_compressor(s.stream_comp);
        assert(silly::silly_compress_active_slots() == 0);
        s.active_slots = 0;
    }
    s.buffered_out_bytes = 0;
    s.producer_paused = false;
    return true;
}

fn bstr(v: bool) -> u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn policy_json(prefix: u8[:], p: PolicyState) -> u8[>..] {
    return str(
        "\"", prefix, "_br\":", bstr(p.br),
        ",\"", prefix, "_zstd\":", bstr(p.zstd),
        ",\"", prefix, "_gzip\":", bstr(p.gzip),
        ",\"", prefix, "_min_size\":", p.min_size,
    );
}

fn snapshot(s: CompressSubject&, accepted: bool) -> u8[>..] {
    let status_s = if accepted {
        "accepted"
    } else {
        "rejected"
    };
    return str(
        "{\"status\":\"", status_s, "\",\"state\":{",
        policy_json("g", s.global_p), ",", policy_json("c", s.child_p), ",", policy_json("s", s.sibling_p),
        ",\"mime_compressible\":", bstr(s.ctx.mime_compressible),
        ",\"has_content_encoding\":", bstr(s.ctx.has_content_encoding), ",\"no_transform\":", bstr(s.ctx.no_transform),
        ",\"is_range_or_206\":", bstr(s.ctx.is_range_or_206),
        ",\"is_bodyless_status_or_head\":", bstr(s.ctx.is_bodyless_status_or_head),
        ",\"strong_etag\":", bstr(s.ctx.strong_etag), ",\"existing_vary\":", bstr(s.ctx.existing_vary),
        ",\"streaming_unknown_len\":", bstr(s.ctx.streaming_unknown_len),
        ",\"below_min_size\":", bstr(s.ctx.below_min_size),
        ",\"active_slots\":", s.active_slots, ",\"buffered_out_bytes\":", s.buffered_out_bytes,
        ",\"producer_paused\":", bstr(s.producer_paused), ",\"last_compressor_inits\":", s.last_compressor_inits,
        ",\"last_encoding\":", s.last_encoding, ",\"last_vary\":", bstr(s.last_vary),
        ",\"last_etag_weakened\":", bstr(s.last_etag_weakened),
        ",\"last_accept_ranges_stripped\":", bstr(s.last_accept_ranges_stripped),
        ",\"last_content_length_cleared\":", bstr(s.last_content_length_cleared), "}}"
    );
}
