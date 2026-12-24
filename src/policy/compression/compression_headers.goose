namespace silly;

import .compression_hints;
import .compression_negotiate;
import .compression_types;
import src.files.mime.mime_types;
import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite_fields;
import src.request.headers.headers;
import src.response.response;

fn compression_status_method_eligible(status: i32, method: const u8[:]) -> bool {
    if header_name_equal(method, "HEAD") {
        return false;
    }
    if header_name_equal(method, "CONNECT") && status < 300 {
        return false;
    }
    if status < 200 || status == 204 || status == 205 || status == 206 || status == 304 {
        return false;
    }
    return true;
}

fn response_head_field_name(response: Response&, index: i64) -> const u8[:] {
    let field = response.header_fields[index];
    return response.header_bytes[field.name_start..field.name_start + field.name_bytes];
}

fn response_head_field_value(response: Response&, index: i64) -> const u8[:] {
    let field = response.header_fields[index];
    return response.header_bytes[field.value_start..field.value_start + field.value_bytes];
}

fn response_has_header(response: Response&, name: const u8[:]) -> bool {
    let head_count = response_head_count(response);
    for i in head_count {
        if header_name_equal(response_head_field_name(response, i), name) {
            return true;
        }
    }
    return false;
}

fn response_has_no_transform(response: Response&) -> bool {
    let head_count = response_head_count(response);
    for i in head_count {
        if header_name_equal(response_head_field_name(response, i), "Cache-Control") {
            let val = response_head_field_value(response, i);
            if header_rewrite_token(val, "no-transform") {
                return true;
            }
        }
    }
    return false;
}

fn response_content_type(response: Response&) -> const u8[:] {
    let head_count = response_head_count(response);
    for i in head_count {
        if header_name_equal(response_head_field_name(response, i), "Content-Type") {
            return response_head_field_value(response, i);
        }
    }
    return "";
}

fn request_has_range(headers: const HeaderView[:]) -> bool {
    for i in headers.len {
        if header_name_equal(headers[i].name, "Range") {
            return true;
        }
    }
    return false;
}

fn compression_mime_eligible(response: Response&, mime_known: bool, mime_compressible: bool) -> bool {
    if mime_known {
        return mime_compressible;
    }
    let ct = response_content_type(response);
    if ct.len == 0 {
        return false;
    }
    return default_mime_attributes(ct).is_compressible;
}

struct CompressionEligibilityContext {
    status: i32 = 0,
    method: const u8[:] = "",
    mime_known: bool = false,
    mime_compressible: bool = false,
    known_length: i64 = -1,
    available_mask: u8 = 0,
}

fn evaluate_compression_eligibility(
    opts: CompressionOptions,
    ctx: CompressionEligibilityContext,
    request_headers: const HeaderView[:],
    response: Response&,
) -> CompressionDecision {
    if !opts.enabled {
        return CompressionDecision {
        };
    }
    if !compression_status_method_eligible(ctx.status, ctx.method) {
        return CompressionDecision {
        };
    }
    if request_has_range(request_headers) {
        return CompressionDecision {
        };
    }
    if response_has_header(response, "Content-Encoding") {
        return CompressionDecision {
        };
    }
    if response_has_header(response, "Content-Range") {
        return CompressionDecision {
        };
    }
    if response_has_no_transform(response) {
        return CompressionDecision {
        };
    }
    if ctx.known_length >= 0 && ctx.known_length < opts.min_size {
        return CompressionDecision {
        };
    }
    let hint, _ = extract_compression_hint(response);
    if hint == CompressionHint.Disable {
        return CompressionDecision {
        };
    }
    if hint == CompressionHint.Auto && !compression_mime_eligible(response, ctx.mime_known, ctx.mime_compressible) {
        return CompressionDecision {
        };
    }
    let parsed = parse_request_accept_encoding(request_headers);
    let codec = negotiate_compression_codec(parsed.pref, opts, ctx.available_mask, parsed.overflow, hint);
    match codec {
        Identity => {
            return CompressionDecision {
            };
        },
        _ => {
            return CompressionDecision {
                codec: codec,
                quality: compression_codec_quality(opts, codec),
                eligible: true,
            };
        },
    }
}

fn append_bytes_to_response(response: Response&, prefix: const u8[:], suffix: const u8[:]) -> i64 {
    let start = response.header_bytes.len;
    for i in prefix.len {
        response.header_bytes.push(prefix[i]);
    }
    for i in suffix.len {
        response.header_bytes.push(suffix[i]);
    }
    return start;
}

struct CompressionHeaderPlan {
    err: ResponseError = ResponseError.None,
    vary_index: i64 = -1,
    vary_satisfied: bool = false,
    vary_empty: bool = false,
    accept_ranges_count: i64 = 0,
    hint_count: i64 = 0,
}

fn plan_compression_headers(
    response: Response&,
    head_count: i64,
    encoding_val: const u8[:],
) -> CompressionHeaderPlan {
    var plan = CompressionHeaderPlan {
    };
    var extra_fields: i64 = 1; // Content-Encoding
    var extra_bytes: i64 = 16 + encoding_val.len; // "Content-Encoding" (16) + token

    for i in head_count {
        let name = response_head_field_name(response, i);
        let val = response_head_field_value(response, i);
        if header_name_equal(name, "Accept-Ranges") {
            plan.accept_ranges_count += 1;
        } else if header_name_equal(name, "X-Compress-Hint") {
            plan.hint_count += 1;
        } else if header_name_equal(name, "Vary") {
            if plan.vary_index < 0 {
                plan.vary_index = i;
                plan.vary_empty = trim_http_space(val).len == 0;
            }
            if header_rewrite_token(val, "*") || header_rewrite_token(val, "Accept-Encoding") {
                plan.vary_satisfied = true;
            }
        } else if header_name_equal(name, "ETag") {
            let trimmed = trim_http_space(val);
            if trimmed.len > 0 && trimmed[0] == '"' {
                let new_val_len = trimmed.len + 2;
                if name.len + 4 + new_val_len > response.limits.header_line_bytes_max {
                    plan.err = ResponseError.HeaderBytesLimit;
                    return plan;
                }
                extra_bytes += new_val_len;
            }
        }
    }

    if plan.vary_index < 0 {
        extra_fields += 1; // Vary: Accept-Encoding
        extra_bytes += 4 + 15; // "Vary" (4) + "Accept-Encoding" (15)
    } else if !plan.vary_satisfied {
        let vary_name = response_head_field_name(response, plan.vary_index);
        let vary_val = response_head_field_value(response, plan.vary_index);
        var new_vary_len: i64 = 15;
        if !plan.vary_empty {
            new_vary_len = vary_val.len + 17; // ", Accept-Encoding" (17)
        }
        if vary_name.len + 4 + new_vary_len > response.limits.header_line_bytes_max {
            plan.err = ResponseError.HeaderBytesLimit;
            return plan;
        }
        extra_bytes += new_vary_len;
    }

    if 16 + 4 + encoding_val.len > response.limits.header_line_bytes_max {
        plan.err = ResponseError.HeaderBytesLimit;
        return plan;
    }
    let removed = plan.accept_ranges_count + plan.hint_count;
    if response.header_fields.len - removed + extra_fields > response.limits.header_count_max {
        plan.err = ResponseError.HeaderCountLimit;
        return plan;
    }
    if response.header_bytes.len + extra_bytes > response.limits.header_bytes_max {
        plan.err = ResponseError.HeaderBytesLimit;
        return plan;
    }
    return plan;
}

fn mutate_compression_headers(response: Response&, head_count: i64, plan: CompressionHeaderPlan) {
    // Single pass to compact Accept-Ranges / X-Compress-Hint and mutate Vary / ETag in-place
    var write_idx: i64 = 0;
    var vary_mutated = false;
    for i in head_count {
        let name = response_head_field_name(response, i);
        if header_name_equal(name, "Accept-Ranges") || header_name_equal(name, "X-Compress-Hint") {
            continue;
        }
        var field = response.header_fields[i];
        if header_name_equal(name, "Vary") && !plan.vary_satisfied && !vary_mutated {
            let old_val = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
            if plan.vary_empty {
                let new_start = append_bytes_to_response(response, "", "Accept-Encoding");
                field.value_start = new_start;
                field.value_bytes = 15;
            } else {
                let new_start = append_bytes_to_response(response, old_val, ", Accept-Encoding");
                field.value_start = new_start;
                field.value_bytes = old_val.len + 17;
            }
            vary_mutated = true;
        } else if header_name_equal(name, "ETag") {
            let old_val = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
            let trimmed = trim_http_space(old_val);
            if trimmed.len > 0 && trimmed[0] == '"' {
                let new_start = append_bytes_to_response(response, "W/", trimmed);
                field.value_start = new_start;
                field.value_bytes = trimmed.len + 2;
            }
        }
        response.header_fields[write_idx] = field;
        write_idx += 1;
    }

    let removed = plan.accept_ranges_count + plan.hint_count;
    if removed > 0 {
        for t in response.trailer_count {
            response.header_fields[write_idx + t] = response.header_fields[head_count + t];
        }
        for _ in removed {
            response.header_fields.pop();
        }
    }
}

fn apply_compression_headers(response: Response&, codec: CompressionCodec) -> ResponseError {
    if codec == CompressionCodec.Identity {
        return ResponseError.None;
    }
    if response.phase != ResponsePhase.Preparing && response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    let encoding_val = compression_codec_token(codec);
    if encoding_val.len == 0 {
        return ResponseError.None;
    }

    let head_count = response_head_count(response);
    let plan = plan_compression_headers(response, head_count, encoding_val);
    if plan.err != ResponseError.None {
        return plan.err;
    }
    mutate_compression_headers(response, head_count, plan);

    let ce_err = add_header(response, "Content-Encoding", encoding_val);
    if ce_err != ResponseError.None {
        return ce_err;
    }
    if plan.vary_index < 0 {
        let vary_err = add_header(response, "Vary", "Accept-Encoding");
        if vary_err != ResponseError.None {
            return vary_err;
        }
    }
    return ResponseError.None;
}
