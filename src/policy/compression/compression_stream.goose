namespace silly;

import src.streaming.core.continuation;

struct StreamCompressor {
    armed: bool = false,
    policy: CompressionOptions = CompressionOptions {
    },
    encodings: EncodingPreference = EncodingPreference {
    },
    encoding_overflow: bool = false,
    request_has_range: bool = false,
    active: bool = false,
    codec: CompressionCodec = CompressionCodec.Identity,
    quality: i32 = 0,
    handle: i64 = 0,
    input_offset: i64 = 0,
    out_len: i64 = 0,
    out_sent: i64 = 0,
    more_output: bool = false,
    finishing: bool = false,
    finished: bool = false,
    failed: bool = false,
    out_buf: u8[CONTINUATION_CHUNK_BYTES] = [0; CONTINUATION_CHUNK_BYTES],
}

fn arm_stream_compressor<D>(comp: StreamCompressor&, driver: D&, request: const Request&) {
    if !driver_compression_enabled(driver) {
        return;
    }
    let policy = driver_compression_policy(driver, request.host_selection.scope, request.target);
    if !policy.enabled {
        return;
    }
    let parsed = parse_request_accept_encoding(request.headers);
    comp.armed = true;
    comp.policy = policy;
    comp.encodings = parsed.pref;
    comp.encoding_overflow = parsed.overflow;
    comp.request_has_range = request_has_range(request.headers);
}

fn select_stream_compression_codec(
    comp: StreamCompressor&,
    response: Response&,
    request_method: const u8[:],
    stream_length: i64,
    mime_known: bool,
    mime_compressible: bool,
) -> CompressionCodec {
    if comp.request_has_range {
        return CompressionCodec.Identity;
    }
    if !compression_status_method_eligible(response.status, request_method) {
        return CompressionCodec.Identity;
    }
    if response_has_header(response, "Content-Encoding") {
        return CompressionCodec.Identity;
    }
    if response_has_header(response, "Content-Range") {
        return CompressionCodec.Identity;
    }
    if response_has_no_transform(response) {
        return CompressionCodec.Identity;
    }
    if stream_length >= 0 && stream_length < comp.policy.min_size {
        return CompressionCodec.Identity;
    }
    let hint, _ = extract_compression_hint(response);
    if hint == CompressionHint.Disable {
        return CompressionCodec.Identity;
    }
    if hint == CompressionHint.Auto && !compression_mime_eligible(response, mime_known, mime_compressible) {
        return CompressionCodec.Identity;
    }
    return negotiate_compression_codec(
        comp.encodings,
        comp.policy,
        runtime_available_codec_mask(),
        comp.encoding_overflow,
        hint,
    );
}

fn activate_stream_compressor_with(
    comp: StreamCompressor&,
    response: Response&,
    request_method: const u8[:],
    stream_length: i64,
    mime_known: bool,
    mime_compressible: bool,
) -> ResponseError {
    if !comp.armed || !comp.policy.enabled {
        return ResponseError.None;
    }
    let codec = select_stream_compression_codec(
        comp, response, request_method, stream_length, mime_known, mime_compressible);
    if codec == CompressionCodec.Identity {
        strip_compression_hints(response);
        return ResponseError.None;
    }
    let quality = compression_codec_quality(comp.policy, codec);
    let handle = compress_stream_open(codec, quality);
    if handle == 0 {
        strip_compression_hints(response);
        return ResponseError.None;
    }
    let header_err = apply_compression_headers(response, codec);
    if header_err != ResponseError.None {
        compress_stream_close(handle);
        return header_err;
    }
    comp.active = true;
    comp.codec = codec;
    comp.quality = quality;
    comp.handle = handle;
    return ResponseError.None;
}

fn activate_stream_compressor(
    comp: StreamCompressor&,
    response: Response&,
    options: ResponseWireOptions&,
    mime_known: bool,
    mime_compressible: bool,
) -> ResponseError {
    let err = activate_stream_compressor_with(
        comp, response, options.request_method, options.stream_length, mime_known, mime_compressible);
    if err == ResponseError.None && comp.active {
        options.stream_length = -1;
    }
    return err;
}

struct StreamCompressStepResult {
    chunk_fully_consumed: bool = false,
    ok: bool = false,
}

fn step_stream_compressor_input(
    comp: StreamCompressor&,
    chunk: const u8[:],
    flush: bool,
) -> StreamCompressStepResult {
    if !comp.active || comp.failed || comp.handle == 0 {
        return StreamCompressStepResult {
        };
    }
    if comp.out_sent < comp.out_len {
        return StreamCompressStepResult {
            chunk_fully_consumed: false,
            ok: true,
        };
    }
    comp.out_len = 0;
    comp.out_sent = 0;

    let remaining = chunk[comp.input_offset..chunk.len];
    let flush_mode = if flush {
        COMPRESS_FLUSH_SYNC
    } else {
        COMPRESS_FLUSH_NONE
    };
    var consumed: i64 = 0;
    var produced: i64 = 0;
    let rc = compress_stream_step(comp.handle, remaining, comp.out_buf, flush_mode, consumed, produced);
    if rc == COMPRESS_STEP_ERROR {
        comp.failed = true;
        return StreamCompressStepResult {
        };
    }
    comp.input_offset += consumed;
    comp.out_len = produced;
    comp.out_sent = 0;
    comp.more_output = (rc == COMPRESS_STEP_MORE_OUTPUT);
    let chunk_fully_consumed = (comp.input_offset == chunk.len) && !comp.more_output;
    if chunk_fully_consumed {
        comp.input_offset = 0;
    }
    return StreamCompressStepResult {
        chunk_fully_consumed: chunk_fully_consumed,
        ok: true,
    };
}

fn step_stream_compressor_finish(comp: StreamCompressor&) -> bool {
    if !comp.active || comp.failed || comp.handle == 0 {
        return false;
    }
    if comp.finished {
        return true;
    }
    if comp.out_sent < comp.out_len {
        return true;
    }
    comp.finishing = true;
    comp.out_len = 0;
    comp.out_sent = 0;

    var consumed: i64 = 0;
    var produced: i64 = 0;
    let rc = compress_stream_step(comp.handle, "", comp.out_buf, COMPRESS_FLUSH_FINISH, consumed, produced);
    if rc == COMPRESS_STEP_ERROR {
        comp.failed = true;
        return false;
    }
    comp.out_len = produced;
    comp.out_sent = 0;
    comp.more_output = (rc == COMPRESS_STEP_MORE_OUTPUT);
    if rc == COMPRESS_STEP_DONE {
        comp.finished = true;
    }
    return true;
}

fn close_stream_compressor(comp: StreamCompressor&) {
    if comp.handle != 0 {
        compress_stream_close(comp.handle);
    }
    comp.armed = false;
    comp.policy = CompressionOptions {
    };
    comp.encodings = EncodingPreference {
    };
    comp.encoding_overflow = false;
    comp.request_has_range = false;
    comp.active = false;
    comp.codec = CompressionCodec.Identity;
    comp.quality = 0;
    comp.handle = 0;
    comp.input_offset = 0;
    comp.out_len = 0;
    comp.out_sent = 0;
    comp.more_output = false;
    comp.finishing = false;
    comp.finished = false;
    comp.failed = false;
}
