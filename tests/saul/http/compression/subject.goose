namespace compress_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

import .subject_eval;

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
    compress_hint: i64 = 0,
    weak_etag: bool = false,
    vary_has_ae_or_star: bool = false,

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
    last_hint_stripped: bool = false,
    last_etag_preserved_weak: bool = false,
    last_vary_deduped: bool = false,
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
        s.sibling_p = s.child_p;
    }
    return true;
}

fn set_response_context(s: CompressSubject&, ctx: ResponseContext) -> bool {
    s.ctx = ctx;
    return true;
}

fn set_hint_and_metadata(s: CompressSubject&, compress_hint: i64, weak_etag: bool, vary_has_ae_or_star: bool) -> bool {
    if compress_hint < 0 || compress_hint > 5 {
        return false;
    }
    s.compress_hint = compress_hint;
    s.weak_etag = weak_etag;
    s.vary_has_ae_or_star = vary_has_ae_or_star;
    return true;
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
        ",\"compress_hint\":", s.compress_hint,
        ",\"weak_etag\":", bstr(s.weak_etag),
        ",\"vary_has_ae_or_star\":", bstr(s.vary_has_ae_or_star),
        ",\"active_slots\":", s.active_slots, ",\"buffered_out_bytes\":", s.buffered_out_bytes,
        ",\"producer_paused\":", bstr(s.producer_paused), ",\"last_compressor_inits\":", s.last_compressor_inits,
        ",\"last_encoding\":", s.last_encoding, ",\"last_vary\":", bstr(s.last_vary),
        ",\"last_etag_weakened\":", bstr(s.last_etag_weakened),
        ",\"last_accept_ranges_stripped\":", bstr(s.last_accept_ranges_stripped),
        ",\"last_content_length_cleared\":", bstr(s.last_content_length_cleared),
        ",\"last_hint_stripped\":", bstr(s.last_hint_stripped),
        ",\"last_etag_preserved_weak\":", bstr(s.last_etag_preserved_weak),
        ",\"last_vary_deduped\":", bstr(s.last_vary_deduped), "}}"
    );
}
