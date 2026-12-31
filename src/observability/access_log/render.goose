namespace silly;

import std;

import src.http.core.http_headers;
import src.observability.access_log.protocol_fields;
import src.observability.access_log.proxy_fields;
import src.observability.access_log.telemetry;
import src.observability.access_log.time_format;
import src.observability.access_log.types;
import src.request.headers.headers;

const ACCESS_LOG_RECORD_MAX = 64 * 1024;

fn access_present(value: const u8[:]) -> FieldValue {
    return FieldValue {
        present: true,
        value: value
    };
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

fn access_resp_header_value(headers: const AccessRespHeaders&, name: const u8[:]) -> FieldValue {
    var idx: i64 = 0;
    while idx < headers.count {
        let entry = headers.entries[idx];
        let entry_name = headers.storage[entry.name_start..entry.name_start + entry.name_bytes];
        if header_name_equal(entry_name, name) {
            let val = headers.storage[entry.val_start..entry.val_start + entry.val_bytes];
            return access_present(trim_http_space(val));
        }
        idx += 1;
    }
    return FieldValue {
    };
}

fn access_env_var_value(env: const AccessEnvVars&, name: const u8[:]) -> FieldValue {
    var idx = env.count - 1;
    while idx >= 0 {
        let entry = env.entries[idx];
        let entry_name = env.storage[entry.name_start..entry.name_start + entry.name_bytes];
        if bytes_eq(entry_name, name) {
            if entry.val_bytes < 0 {
                return FieldValue {
                };
            }
            return access_present(env.storage[entry.val_start..entry.val_start + entry.val_bytes]);
        }
        idx -= 1;
    }
    return FieldValue {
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

fn access_telemetry_i64_field(v: i64, buf: u8[:]) -> FieldValue {
    let n = access_format_i64_into(v, buf);
    return if n >= 0 {
        access_present(buf[..n])
    } else {
        FieldValue {
        }
    };
}

fn access_telemetry_slice_field(val: const u8[:]) -> FieldValue {
    return if val.len > 0 {
        access_present(val)
    } else {
        FieldValue {
        }
    };
}

fn access_core_field_value(field: AccessLogField, data: AccessLogData, buf: u8[:]) -> FieldValue {
    if field == AccessLogField.Error {
        return access_present(data.error);
    }
    let direct = match field {
        H => data.peer,
        T => data.timestamp,
        R => data.request_line,
        M => data.method,
        V => data.authority,
        _ => "",
    };
    if direct.len > 0 {
        return access_present(direct);
    }
    let t .= data.telemetry;
    if t != null {
        return match field {
            U => access_telemetry_slice_field(access_clamp_slice(t.remote_user, t.remote_user_bytes)),
            LocalAddr => access_telemetry_slice_field(access_clamp_slice(t.local_addr, t.local_addr_bytes)),
            Protocol => access_telemetry_slice_field(access_clamp_slice(t.protocol, t.protocol_bytes)),
            UrlPath => access_telemetry_slice_field(access_clamp_slice(t.url_path, t.url_path_bytes)),
            ServerName => access_telemetry_slice_field(access_clamp_slice(t.host_name, t.host_name_bytes)),
            Query => access_present(access_clamp_slice(t.query, t.query_bytes)),
            Port => access_telemetry_i64_field(t.local_port, buf),
            LocalPort => access_telemetry_i64_field(t.local_port, buf),
            RemotePort => access_telemetry_i64_field(t.remote_port, buf),
            OrigStatus => access_telemetry_i64_field(t.orig_status, buf),
            ConnectionId => access_telemetry_i64_field(t.connection_id, buf),
            RequestId => access_telemetry_i64_field(t.request_id, buf),
            _ => {
                let proto_val = access_protocol_field_value(field, t, buf);
                if proto_val.present {
                    return proto_val;
                }
                return access_proxy_field_value(field, t, buf);
            },
        };
    }
    return FieldValue {
    };
}

fn access_clamp_slice(buf: const u8[:], n: i64) -> const u8[:] {
    if n <= 0 {
        return "";
    }
    return buf[..min(n, buf.len)];
}

fn access_render_telemetry_op(out: AccessRecordWriter&, source: const u8[:], op: AccessLogOperation,
    data: AccessLogData, escape: AccessLogEscape) -> bool {
        let spec = source[op.start..op.start + op.bytes];
        let t .= data.telemetry;
        if op.kind == AccessLogOpKind.EnvVar {
            if t != null {
                let runtime_val = access_env_var_value(t.env, spec);
                if runtime_val.present {
                    return access_render_value(out, runtime_val, op.quoted, escape);
                }
            }
            return access_render_value(out, request_env_get(data.request_env, spec), op.quoted, escape);
        }
        guard t else {
            return access_render_value(out, FieldValue {
            }, op.quoted, escape);
        }
        if op.kind == AccessLogOpKind.RespHeader {
            return access_render_value(out, access_resp_header_value(t.final_resp_headers, spec), op.quoted, escape);
        }
        if op.kind == AccessLogOpKind.OrigRespHeader {
            return access_render_value(out, access_resp_header_value(t.orig_resp_headers, spec), op.quoted, escape);
        }
        var tbuf: u8[128] = [0; 128];
        let n = format_wall_time_into(t.timing.wall_us, spec, tbuf);
        let val = if n >= 0 {
            access_present(tbuf[..n])
        } else {
            FieldValue {
            }
        };
        return access_render_value(out, val, op.quoted, escape);
    }

fn access_render_operation(out: AccessRecordWriter&, source: const u8[:], op: AccessLogOperation,
    data: AccessLogData, escape: AccessLogEscape) -> bool {
        if op.kind == AccessLogOpKind.Literal {
            return access_append(out, source[op.start..op.start + op.bytes]);
        }
        if op.kind == AccessLogOpKind.Header {
            let name = source[op.start..op.start + op.bytes];
            for field in data.headers {
                if header_name_equal(field.name, name) {
                    return access_render_value(out, access_present(trim_http_space(field.value)), op.quoted, escape);
                }
            }
            return access_render_value(out, FieldValue {
            }, op.quoted, escape);
        }
        if op.kind == AccessLogOpKind.RespHeader || op.kind == AccessLogOpKind.OrigRespHeader
            || op.kind == AccessLogOpKind.EnvVar || op.kind == AccessLogOpKind.TimeFormat {
                return access_render_telemetry_op(out, source, op, data, escape);
        }
        if op.field == AccessLogField.S || op.field == AccessLogField.B || op.field == AccessLogField.Duration {
            var number: u8[>..] = [];
            let present = access_numeric_value(number, op.field, data);
            return access_render_value(out, FieldValue {
                present: present,
                value: number
            }, op.quoted, escape);
        }
        var buf: u8[512] = [0; 512];
        let val = access_core_field_value(op.field, data, buf);
        return access_render_value(out, val, op.quoted, escape);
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
