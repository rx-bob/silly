namespace silly;

// Compresses a buffered response in-place when compression is enabled and eligible.
fn maybe_compress_buffered_response<D>(driver: D&, request: const Request&, response: Response&) -> ResponseError {
    if !driver_compression_enabled(driver) || response.mode != ResponseBodyMode.Buffered {
        return ResponseError.None;
    }
    let policy = driver_compression_policy(driver, request.host_selection.scope, request.target);
    if !policy.enabled {
        return ResponseError.None;
    }
    if response.output.len == 0 || response.output.len < policy.min_size {
        strip_compression_hints(response);
        return ResponseError.None;
    }
    let ctx = CompressionEligibilityContext {
        status: response.status,
        method: request.method,
        mime_known: false,
        mime_compressible: false,
        known_length: response.output.len,
        available_mask: runtime_available_codec_mask(),
    };
    let decision = evaluate_compression_eligibility(policy, ctx, request.headers, response);
    if !decision.eligible {
        strip_compression_hints(response);
        return ResponseError.None;
    }
    let cap = min(response.limits.output_bytes_max, response.output.len + 128 + (response.output.len / 16384) * 8);
    if cap <= 0 {
        strip_compression_hints(response);
        return ResponseError.None;
    }
    var compressed: u8[>..] = [];
    resize(compressed, cap, 0);
    let compressed_len = compress_oneshot(decision.codec, decision.quality, response.output, compressed);
    if compressed_len < 0 {
        strip_compression_hints(response);
        return ResponseError.None;
    }
    let header_err = apply_compression_headers(response, decision.codec);
    if header_err != ResponseError.None {
        return header_err;
    }
    resize(compressed, compressed_len);
    response.output = copy(compressed);
    return ResponseError.None;
}
