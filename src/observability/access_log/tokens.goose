namespace silly;

import src.http.core.http_headers;
import src.observability.access_log.token_ext;
import src.observability.access_log.types;
import src.request.headers.headers;

fn access_short_token(code: u8, end: i64) -> AccessToken {
    let field = match code {
        'h' => AccessLogField.H,
        'l' => AccessLogField.L,
        'u' => AccessLogField.U,
        't' => AccessLogField.T,
        'r' => AccessLogField.R,
        's' => AccessLogField.S,
        'b' => AccessLogField.B,
        'm' => AccessLogField.M,
        'V' => AccessLogField.V,
        'A' => AccessLogField.LocalAddr,
        'H' => AccessLogField.Protocol,
        'U' => AccessLogField.UrlPath,
        'v' => AccessLogField.ServerName,
        'p' => AccessLogField.Port,
        'q' => AccessLogField.Query,
        _ => {
            return AccessToken {
                end: end,
                ..
            };
        },
    };
    return access_field_token(field, end);
}

fn access_named_op_token(kind: AccessLogOpKind, start: i64, bytes: i64, required: i64, end: i64) -> AccessToken {
    return AccessToken {
        valid: true,
        operation: AccessLogOperation {
            kind: kind,
            start: start,
            bytes: bytes,
            ..
        },
        required: required,
        end: end,
    };
}

fn access_orig_token(format: const u8[:], start: i64) -> AccessToken {
    if start >= format.len {
        return AccessToken {
            end: format.len,
            ..
        };
    }
    if format[start] == 's' {
        return access_field_token(AccessLogField.OrigStatus, start + 1);
    }
    if format[start] != '{' {
        return AccessToken {
            end: start + 1,
            ..
        };
    }
    let name_start = start + 1;
    var close = name_start;
    while close < format.len && format[close] != '}' {
        close += 1;
    }
    if close + 1 >= format.len {
        return AccessToken {
            end: format.len,
            ..
        };
    }
    let end = close + 2;
    let name = format[name_start..close];
    if format[close + 1] == 'o' && valid_header_name(name) {
        return access_named_op_token(AccessLogOpKind.OrigRespHeader, name_start, name.len,
            ACCESS_CAP_ORIG_RESP, end);
    }
    return AccessToken {
        end: end,
        ..
    };
}

fn access_valid_time_fmt(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 96 {
        return false;
    }
    for i in 0..name.len {
        if name[i] == 0 {
            return false;
        }
    }
    return true;
}

fn access_valid_env_name(name: const u8[:]) -> bool {
    if name.len == 0 {
        return false;
    }
    for i in 0..name.len {
        if name[i] == 0 {
            return false;
        }
    }
    return true;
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
    let suffix = format[close + 1];
    let end = close + 2;
    if suffix == 'i' && valid_header_name(name) {
        return access_named_op_token(AccessLogOpKind.Header, start, name.len, access_log_header_bit(name), end);
    }
    if suffix == 'o' && valid_header_name(name) {
        return access_named_op_token(AccessLogOpKind.RespHeader, start, name.len, ACCESS_CAP_RESP_HEADERS, end);
    }
    if suffix == 'p' {
        if name == "local" {
            return access_field_token(AccessLogField.LocalPort, end);
        }
        if name == "remote" {
            return access_field_token(AccessLogField.RemotePort, end);
        }
        return AccessToken {
            end: end,
            ..
        };
    }
    if suffix == 't' && access_valid_time_fmt(name) {
        return access_named_op_token(AccessLogOpKind.TimeFormat, start, name.len, ACCESS_CAP_TIME_FMT, end);
    }
    if suffix == 'e' && access_valid_env_name(name) {
        return access_named_op_token(AccessLogOpKind.EnvVar, start, name.len, ACCESS_CAP_ENV_VARS, end);
    }
    if suffix == 'x' {
        return access_ext_token(name, end);
    }
    return AccessToken {
        end: end,
        ..
    };
}
