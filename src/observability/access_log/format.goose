namespace silly;

import std;

import src.http.core.http_headers;
import src.observability.access_log.types;
import src.request.forms.request;
import src.request.headers.headers;

const ACCESS_LOG_COMBINED = "%h %l %u %t \"%r\" %s %b \"%{Referer}i\" \"%{User-agent}i\"";
const ACCESS_LOG_RECORD_MAX = 64 * 1024;

fn access_log_header_bit(name: const u8[:]) -> i64 {
    if header_name_equal(name, "Referer") {
        return ACCESS_FIELD_REFERER;
    }
    if header_name_equal(name, "User-agent") {
        return ACCESS_FIELD_AGENT;
    }
    return ACCESS_FIELD_HEADERS;
}

fn access_log_field_bit(field: AccessLogField) -> i64 {
    return match field {
        H => ACCESS_FIELD_H,
        L => ACCESS_FIELD_L,
        U => ACCESS_FIELD_U,
        T => ACCESS_FIELD_T,
        R => ACCESS_FIELD_R,
        S => ACCESS_FIELD_S,
        B => ACCESS_FIELD_B,
        M => ACCESS_FIELD_M,
        V => ACCESS_FIELD_V,
        Duration => ACCESS_FIELD_DURATION,
        Error => ACCESS_FIELD_ERROR,
        _ => 0,
    };
}

fn access_log_add_op(result: AccessLogFormat&, op: AccessLogOperation) -> bool {
    if result.op_count >= ACCESS_LOG_OPS_MAX {
        return false;
    }
    result.ops[result.op_count] = op;
    result.op_count += 1;
    return true;
}

fn access_log_format_error(result: AccessLogFormat&, format: const u8[:], start: i64, end: i64) {
    let count = min(result.error_token.cap, end - start);
    result.error_token.append(format[start..start + count]);
    result.error_bytes = end - start;
}

fn access_log_literal(result: AccessLogFormat&, start: i64, end: i64) -> bool {
    if end == start {
        return true;
    }
    return access_log_add_op(result, AccessLogOperation {
            kind: AccessLogOpKind.Literal,
            start: start,
            bytes: end - start,
        });
}

struct AccessToken {
    valid: bool = false,
    operation: AccessLogOperation = AccessLogOperation {
    },
    required: i64 = 0,
    end: i64 = 0,
}

fn access_short_token(code: u8, end: i64) -> AccessToken {
    var field: AccessLogField;
    match code {
        'h' => {
            field = AccessLogField.H;
        },
        'l' => {
            field = AccessLogField.L;
        },
        'u' => {
            field = AccessLogField.U;
        },
        't' => {
            field = AccessLogField.T;
        },
        'r' => {
            field = AccessLogField.R;
        },
        's' => {
            field = AccessLogField.S;
        },
        'b' => {
            field = AccessLogField.B;
        },
        'm' => {
            field = AccessLogField.M;
        },
        'V' => {
            field = AccessLogField.V;
        },
        _ => {
            return AccessToken {
                end: end,
                ..
            };
        },
    }
    return AccessToken {
        valid: true,
        operation: AccessLogOperation {
            kind: AccessLogOpKind.Field,
            field: field,
            ..
        },
        required: access_log_field_bit(field),
        end: end,
    };
}

fn access_named_token(format: const u8[:], start: i64) -> AccessToken {
    var close = start;
    while close < format.len && format[close] != '}' {
        close += 1;
    }
    if close + 1 >= format.len {
        return AccessToken {
            end: format.len,
            ..
        };
    }
    let name = format[start..close];
    let end = close + 2;
    if format[close + 1] == 'i' && valid_header_name(name) {
        return AccessToken {
            valid: true,
            operation: AccessLogOperation {
                kind: AccessLogOpKind.Header,
                start: start,
                bytes: name.len,
                ..
            },
            required: access_log_header_bit(name),
            end: end,
        };
    }
    if format[close + 1] == 'x' && (name == "duration" || name == "error") {
        let field = if name == "duration" {
            AccessLogField.Duration
        } else {
            AccessLogField.Error
        };
        return AccessToken {
            valid: true,
            operation: AccessLogOperation {
                kind: AccessLogOpKind.Field,
                field: field,
                ..
            },
            required: access_log_field_bit(field),
            end: end,
        };
    }
    return AccessToken {
        end: end,
        ..
    };
}

fn access_unescaped_quote(format: const u8[:], index: i64) -> bool {
    if index < 0 || index >= format.len || format[index] != '"' {
        return false;
    }
    var before = index - 1;
    while before >= 0 && format[before] == '\\' {
        before -= 1;
    }
    return (index - before - 1) % 2 == 0;
}

fn access_log_compile(format: const u8[:], escape: AccessLogEscape) -> AccessLogFormat {
    var result = AccessLogFormat {
        escape: escape,
        ..
    };
    var literal_start: i64 = 0;
    var index: i64 = 0;
    while index < format.len {
        if format[index] != '%' {
            index += 1;
            continue;
        }
        let token_start = index;
        if index + 1 >= format.len {
            access_log_format_error(result, format, index, format.len);
            return result;
        }
        if format[index + 1] == '%' {
            if !access_log_literal(result, literal_start, token_start)
                || !access_log_literal(result, index + 1, index + 2) {
                access_log_format_error(result, format, index, index + 2);
                return result;
            }
            index += 2;
            literal_start = index;
            continue;
        }
        var token = if format[index + 1] == '{' {
            access_named_token(format, index + 2)
        } else {
            access_short_token(format[index + 1], index + 2)
        };
        if !token.valid {
            access_log_format_error(result, format, token_start, token.end);
            return result;
        }
        let quoted = escape == AccessLogEscape.JSON && token_start > literal_start
            && access_unescaped_quote(format, token_start - 1) && access_unescaped_quote(format, token.end);
        token.operation.quoted = quoted;
        let literal_end = if quoted {
            token_start - 1
        } else {
            token_start
        };
        if !access_log_literal(result, literal_start, literal_end) || !access_log_add_op(result, token.operation) {
            access_log_format_error(result, format, token_start, token.end);
            return result;
        }
        result.required_fields |= token.required;
        index = token.end;
        if quoted {
            index += 1;
        }
        literal_start = index;
    }
    if !access_log_literal(result, literal_start, format.len) {
        access_log_format_error(result, format, literal_start, format.len);
        return result;
    }
    result.valid = true;
    return result;
}

fn access_present(value: const u8[:]) -> FieldValue {
    return FieldValue {
        present: true,
        value: value
    };
}

fn access_data_value(format_text: const u8[:], op: AccessLogOperation, data: AccessLogData) -> FieldValue {
    if op.kind == AccessLogOpKind.Header {
        let name = format_text[op.start..op.start + op.bytes];
        for field in data.headers {
            if header_name_equal(field.name, name) {
                return access_present(trim_http_space(field.value));
            }
        }
        return FieldValue {
        };
    }
    if op.field == AccessLogField.Error {
        return access_present(data.error);
    }
    let value = match op.field {
        H => data.peer,
        T => data.timestamp,
        R => data.request_line,
        M => data.method,
        V => data.authority,
        _ => "",
    };
    return FieldValue {
        present: value.len > 0,
        value: value
    };
}

fn access_numeric_value(out: u8[>..]&, field: AccessLogField, data: AccessLogData) -> bool {
    if field == AccessLogField.S {
        if data.status <= 0 {
            return false;
        }
        format(out, data.status);
        return true;
    }
    if field == AccessLogField.B {
        format(out, data.payload_bytes);
        return true;
    }
    if field != AccessLogField.Duration || data.duration_us < 0 {
        return false;
    }
    format(out, data.duration_us / 1000000);
    let fraction = data.duration_us % 1000000;
    if fraction != 0 {
        out.push('.');
        var place: i64 = 100000;
        while place > 0 {
            out.push(('0' + fraction / place % 10) as u8);
            place /= 10;
        }
    }
    return true;
}

fn access_hex_lower(value: u8) -> u8 {
    return if value < 10 {
        '0' + value
    } else {
        'a' + value - 10
    };
}

struct AccessRecordWriter {
    storage: u8[:],
    used: i64 = 0,
}

fn access_append(out: AccessRecordWriter&, value: const u8[:]) -> bool {
    if value.len > out.storage.len - out.used {
        return false;
    }
    for index in value.len {
        out.storage[out.used + index] = value[index];
    }
    out.used += value.len;
    return true;
}

fn access_append_byte(out: AccessRecordWriter&, byte: u8, escape: AccessLogEscape) -> bool {
    if escape == AccessLogEscape.Apache {
        if byte >= 0x20 && byte <= 0x7c && byte != '"' {
            return access_append(out, [byte]);
        }
        let encoded: u8[4] = ['\\', 'x', access_hex_lower(byte >> 4), access_hex_lower(byte & 15)];
        return access_append(out, encoded);
    }
    if byte >= 0x20 && byte <= 0x7d && byte != '"' && byte != '\\' {
        return access_append(out, [byte]);
    }
    if byte == '"' || byte == '\\' {
        let escaped: u8[2] = ['\\', byte];
        return access_append(out, escaped);
    }
    let encoded: u8[6] = ['\\', 'u', '0', '0', access_hex_lower(byte >> 4), access_hex_lower(byte & 15)];
    return access_append(out, encoded);
}

fn access_render_value(out: AccessRecordWriter&, value: FieldValue, quoted: bool, escape: AccessLogEscape) -> bool {
    if !value.present {
        return access_append(out, if escape == AccessLogEscape.Apache {
                "-"
            } else {
                "null"
            });
    }
    if quoted && !access_append(out, "\"") {
        return false;
    }
    for byte in value.value {
        if !access_append_byte(out, byte, escape) {
            return false;
        }
    }
    return !quoted || access_append(out, "\"");
}

fn access_render_operation(out: AccessRecordWriter&, source: const u8[:], op: AccessLogOperation,
    data: AccessLogData, escape: AccessLogEscape) -> bool {
    if op.kind == AccessLogOpKind.Literal {
        return access_append(out, source[op.start..op.start + op.bytes]);
    }
    if op.kind == AccessLogOpKind.Header {
        return access_render_value(out, access_data_value(source, op, data), op.quoted, escape);
    }
    if op.field == AccessLogField.S || op.field == AccessLogField.B || op.field == AccessLogField.Duration {
        var number: u8[>..] = [];
        let present = access_numeric_value(number, op.field, data);
        return access_render_value(out, FieldValue {
                present: present,
                value: number
            }, op.quoted, escape);
    }
    return access_render_value(out, access_data_value(source, op, data), op.quoted, escape);
}

fn render_access_log_into(storage: u8[:], format_text: const u8[:], compiled: const AccessLogFormat&,
    data: AccessLogData) -> i64 {
    if !compiled.valid {
        return -1;
    }
    var out = AccessRecordWriter {
        storage: storage[..min(storage.len, ACCESS_LOG_RECORD_MAX)],
    };
    for op in compiled.ops[..compiled.op_count] {
        if !access_render_operation(out, format_text, op, data, compiled.escape) {
            return -1;
        }
    }
    return if access_append(out, "\n") {
        out.used
    } else {
        -1
    };
}

fn render_access_log(out: u8[>..]&, format_text: const u8[:], compiled: const AccessLogFormat&,
    data: AccessLogData) -> AccessLogRenderResult {
    var storage: u8[ACCESS_LOG_RECORD_MAX] = [0; ACCESS_LOG_RECORD_MAX];
    let count = render_access_log_into(storage, format_text, compiled, data);
    if count < 0 {
        return AccessLogRenderResult.Overflow;
    }
    out.append(storage[..count]);
    return AccessLogRenderResult.Ok;
}
