namespace silly;

import src.policy.header_rewrite.header_rewrite_types;
import src.request.forms.request;

const REQUEST_ENV_NAME_BYTES_MAX: i64 = 256;
const REQUEST_ENV_VALUE_BYTES_MAX: i64 = 4096;
const REQUEST_ENV_PER_SCOPE_MAX: i64 = 64;
const REQUEST_ENV_DECLS_MAX: i64 = 2048;
const REQUEST_ENV_COMPILED_ENTRIES_MAX: i64 = 8192;
const REQUEST_ENV_STORAGE_BYTES_MAX: i64 = 65536;

struct RequestEnvEntry {
    name: const u8[:] = "",
    value: const u8[:] = "",
}

struct RequestEnvView {
    commands: const HeaderRewriteCommand[:] = EMPTY_HEADER_REWRITE_COMMANDS,
    bytes: const u8[:] = "",
}

fn is_env_rewrite_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.EnvSet || op == HeaderRewrite.EnvUnset;
}

fn request_env_is_alpha(byte: u8) -> bool {
    return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z');
}

fn request_env_is_digit(byte: u8) -> bool {
    return byte >= '0' && byte <= '9';
}

fn valid_request_env_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > REQUEST_ENV_NAME_BYTES_MAX {
        return false;
    }
    let first = name[0];
    if !request_env_is_alpha(first) && first != '_' {
        return false;
    }
    for index in 1..name.len {
        let byte = name[index];
        if !request_env_is_alpha(byte) && !request_env_is_digit(byte) && byte != '_' {
            return false;
        }
    }
    return true;
}

fn valid_request_env_value(value: const u8[:]) -> bool {
    if value.len > REQUEST_ENV_VALUE_BYTES_MAX {
        return false;
    }
    for byte in value {
        if byte == 0 || byte == 0x7f || (byte < 0x20 && byte != 0x09) {
            return false;
        }
    }
    return true;
}

fn request_env_bytes_equal(left: const u8[:], right: const u8[:]) -> bool {
    if left.len != right.len {
        return false;
    }
    for index in left.len {
        if left[index] != right[index] {
            return false;
        }
    }
    return true;
}

fn request_env_entry_from(bytes: const u8[:], command: HeaderRewriteCommand) -> RequestEnvEntry {
    return RequestEnvEntry {
        name: bytes[command.name_start..command.name_start + command.name_bytes],
        value: bytes[command.value_start..command.value_start + command.value_bytes],
    };
}

fn request_env_get(view: RequestEnvView, name: const u8[:]) -> FieldValue {
    for command in view.commands {
        let entry_name = view.bytes[command.name_start..command.name_start + command.name_bytes];
        if request_env_bytes_equal(entry_name, name) {
            return FieldValue {
                present: true,
                value: view.bytes[command.value_start..command.value_start + command.value_bytes],
            };
        }
    }
    return FieldValue {
    };
}

fn request_env_count(view: RequestEnvView) -> i64 {
    return view.commands.len;
}

fn request_env_at(view: RequestEnvView, index: i64) -> RequestEnvEntry {
    assert(index >= 0);
    assert(index < view.commands.len);
    return request_env_entry_from(view.bytes, view.commands[index]);
}

fn request_env_empty(view: RequestEnvView) -> bool {
    return view.commands.len == 0;
}
