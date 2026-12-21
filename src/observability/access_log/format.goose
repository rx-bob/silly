namespace silly;

import std;

import src.observability.access_log.render;
import src.observability.access_log.tokens;
import src.observability.access_log.types;

const ACCESS_LOG_COMBINED = "%h %l %u %t \"%r\" %s %b \"%{Referer}i\" \"%{User-agent}i\"";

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
        } else if format[index + 1] == '<' {
            access_orig_token(format, index + 2)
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
