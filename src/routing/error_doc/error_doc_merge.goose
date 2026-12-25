namespace silly;

import src.http.core.http_headers;
import src.response.response;
import src.routing.error_doc.error_doc_types;

fn is_error_doc_stripped_orig_header(name: const u8[:]) -> bool {
    return header_name_equal(name, "Content-Type")
        || header_name_equal(name, "Content-Language")
        || header_name_equal(name, "Content-Encoding")
        || header_name_equal(name, "Content-Length")
        || header_name_equal(name, "Transfer-Encoding")
        || header_name_equal(name, "Content-Range");
}

fn is_error_doc_imported_header(name: const u8[:]) -> bool {
    return header_name_equal(name, "Content-Type")
        || header_name_equal(name, "Content-Language")
        || header_name_equal(name, "Set-Cookie");
}

fn error_doc_append_header_buf(fields: HeaderField[:], field_count: i64&,
    bytes: u8[:], bytes_len: i64&, name: const u8[:], value: const u8[:]) -> bool {
        if field_count >= fields.len || name.len + value.len > bytes.len - bytes_len {
            return false;
        }
        let name_start = bytes_len;
        for index in name.len {
            bytes[name_start + index] = name[index];
        }
        let value_start = name_start + name.len;
        for index in value.len {
            bytes[value_start + index] = value[index];
        }
        fields[field_count] = HeaderField {
            name_start: name_start,
            name_bytes: name.len,
            value_start: value_start,
            value_bytes: value.len,
        };
        field_count += 1;
        bytes_len = value_start + value.len;
        return true;
    }

fn snapshot_error_doc_orig(slot: ErrorDocSlot&, response: Response&) {
    slot.orig_status = response.status;
    slot.orig_field_count = 0;
    slot.orig_header_bytes_len = 0;
    let header_count = response.header_fields.len - response.trailer_count;
    for index in header_count {
        let field = response.header_fields[index];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
        if !error_doc_append_header_buf(slot.orig_fields, slot.orig_field_count,
            slot.orig_header_bytes, slot.orig_header_bytes_len, name, value) {
                break;
            }
    }
    if response.output.len <= ERROR_DOC_FALLBACK_BODY_MAX {
        slot.orig_body_len = response.output.len;
        slot.orig_body_truncated = false;
    } else {
        slot.orig_body_len = ERROR_DOC_FALLBACK_BODY_MAX;
        slot.orig_body_truncated = true;
    }
    for index in slot.orig_body_len {
        slot.orig_body[index] = response.output[index];
    }
}

fn restore_error_doc_fallback(slot: ErrorDocSlot&, response: Response&) {
    response.header_fields.clear();
    response.header_bytes.clear();
    response.output.clear();
    response.trailer_count = 0;
    response.status = slot.orig_status;
    response.phase = ResponsePhase.Prepared;
    response.mode = ResponseBodyMode.Buffered;
    response.error = ResponseError.None;
    for index in slot.orig_field_count {
        let field = slot.orig_fields[index];
        response.header_fields.push(field);
    }
    response.header_bytes.append(slot.orig_header_bytes[..slot.orig_header_bytes_len]);
    response.output.append(slot.orig_body[..slot.orig_body_len]);
}

fn merge_error_doc_buffered(orig: Response&, doc: Response&) -> bool {
    if doc.output.len > orig.limits.output_bytes_max {
        return false;
    }
    var merged_fields: HeaderField[ERROR_DOC_FALLBACK_HEADERS_MAX] = [EMPTY_ERROR_DOC_HEADER_FIELD;
        ERROR_DOC_FALLBACK_HEADERS_MAX];
    var merged_count: i64 = 0;
    var merged_bytes: u8[ERROR_DOC_FALLBACK_HEADER_BYTES_MAX] = [0; ERROR_DOC_FALLBACK_HEADER_BYTES_MAX];
    var merged_bytes_len: i64 = 0;
    let orig_count = orig.header_fields.len - orig.trailer_count;
    for index in orig_count {
        let field = orig.header_fields[index];
        let name = orig.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if is_error_doc_stripped_orig_header(name) {
            continue;
        }
        let value = orig.header_bytes[field.value_start..field.value_start + field.value_bytes];
        if !error_doc_append_header_buf(merged_fields, merged_count,
            merged_bytes, merged_bytes_len, name, value) {
                return false;
            }
    }
    let doc_count = doc.header_fields.len - doc.trailer_count;
    for index in doc_count {
        let field = doc.header_fields[index];
        let name = doc.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if !is_error_doc_imported_header(name) {
            continue;
        }
        let value = doc.header_bytes[field.value_start..field.value_start + field.value_bytes];
        if !error_doc_append_header_buf(merged_fields, merged_count,
            merged_bytes, merged_bytes_len, name, value) {
                return false;
            }
    }
    if merged_count > orig.limits.header_count_max || merged_bytes_len > orig.limits.header_bytes_max {
        return false;
    }
    orig.header_fields.clear();
    orig.header_bytes.clear();
    orig.output.clear();
    orig.trailer_count = 0;
    for index in merged_count {
        orig.header_fields.push(merged_fields[index]);
    }
    orig.header_bytes.append(merged_bytes[..merged_bytes_len]);
    orig.output.append(doc.output);
    return true;
}

fn merge_error_doc_stream_headers(slot: ErrorDocSlot&, doc_response: Response&) -> ResponseError {
    var merged_fields: HeaderField[ERROR_DOC_FALLBACK_HEADERS_MAX] = [EMPTY_ERROR_DOC_HEADER_FIELD;
        ERROR_DOC_FALLBACK_HEADERS_MAX];
    var merged_count: i64 = 0;
    var merged_bytes: u8[ERROR_DOC_FALLBACK_HEADER_BYTES_MAX] = [0; ERROR_DOC_FALLBACK_HEADER_BYTES_MAX];
    var merged_bytes_len: i64 = 0;
    for index in slot.orig_field_count {
        let field = slot.orig_fields[index];
        let name = slot.orig_header_bytes[field.name_start..field.name_start + field.name_bytes];
        if is_error_doc_stripped_orig_header(name) {
            continue;
        }
        let value = slot.orig_header_bytes[field.value_start..field.value_start + field.value_bytes];
        if !error_doc_append_header_buf(merged_fields, merged_count,
            merged_bytes, merged_bytes_len, name, value) {
                return ResponseError.HeaderBytesLimit;
            }
    }
    let doc_count = doc_response.header_fields.len - doc_response.trailer_count;
    for index in doc_count {
        let field = doc_response.header_fields[index];
        let name = doc_response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if !is_error_doc_imported_header(name) {
            continue;
        }
        let value = doc_response.header_bytes[field.value_start..field.value_start + field.value_bytes];
        if !error_doc_append_header_buf(merged_fields, merged_count,
            merged_bytes, merged_bytes_len, name, value) {
                return ResponseError.HeaderBytesLimit;
            }
    }
    if merged_count > doc_response.limits.header_count_max {
        return ResponseError.HeaderCountLimit;
    }
    if merged_bytes_len > doc_response.limits.header_bytes_max {
        return ResponseError.HeaderBytesLimit;
    }
    doc_response.header_fields.clear();
    doc_response.header_bytes.clear();
    doc_response.trailer_count = 0;
    for index in merged_count {
        doc_response.header_fields.push(merged_fields[index]);
    }
    doc_response.header_bytes.append(merged_bytes[..merged_bytes_len]);
    doc_response.status = slot.orig_status;
    return ResponseError.None;
}
