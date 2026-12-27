namespace silly;

import src.files.core.file_metadata;
import src.files.core.file_types;
import src.files.custom_handler.extension_types;
import src.policy.header_rewrite.header_rewrite_types;
import src.policy.request_env.request_env_types;

const SCRIPT_PROBE_SEGMENTS_MAX: i64 = 64;

enum ScriptPathStatus {
    Valid,
    InvalidPath,
    PathLimit,
    OutsideMount,
}

struct ScriptResolution {
    matched: bool = false,
    handler_id: i64 = -1,
    entry_index: i64 = -1,
    script_name: u8[..4096] = [],
    path_info: u8[..4096] = [],
    local_path: u8[..4096] = [],
    raw_target: u8[..8192] = [],
    mount_prefix: u8[..4096] = [],
    root: FileRoot = FileRoot {
    },
    metadata: FileMetadata = FileMetadata {
    },
    env_start: i64 = 0,
    env_count: i64 = 0,
}

fn script_hex_val(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' {
        return ch - '0';
    }
    if ch >= 'a' && ch <= 'f' {
        return (ch - 'a') + 10;
    }
    if ch >= 'A' && ch <= 'F' {
        return (ch - 'A') + 10;
    }
    return -1;
}

fn script_decode_path(raw_path: const u8[:], decoded: u8[..4096]&) -> bool {
    decoded.clear();
    var i: i64 = 0;
    while i < raw_path.len {
        let ch = raw_path[i];
        var out_ch: u8 = ch;
        if ch == '%' {
            if i + 2 >= raw_path.len {
                return false;
            }
            let hi = script_hex_val(raw_path[i + 1]);
            let lo = script_hex_val(raw_path[i + 2]);
            if hi < 0 || lo < 0 {
                return false;
            }
            out_ch = ((hi * 16) + lo) as u8;
            if out_ch == '/' || out_ch == '\\' || out_ch == 0 {
                return false;
            }
            i += 3;
        } else {
            if ch == '\\' {
                return false;
            }
            i += 1;
        }
        if out_ch < 0x20 || out_ch == 0x7f {
            return false;
        }
        decoded.push(out_ch);
    }
    return decoded.len > 0 && decoded[0] == '/';
}

fn script_pop_segment(norm: u8[..4096]&, seg_offs: i64[..4096]&) {
    if seg_offs.len > 0 {
        let target_len = seg_offs[seg_offs.len - 1];
        seg_offs.pop();
        while norm.len > target_len {
            norm.pop();
        }
    }
}

fn script_push_segment(
    norm: u8[..4096]&,
    seg_offs: i64[..4096]&,
    seg: const u8[:]
) {
    seg_offs.push(norm.len);
    norm.push('/');
    for b in seg {
        norm.push(b);
    }
}

fn script_normalize_dots(
    decoded: const u8[:],
    norm: u8[..4096]&,
    has_double_slash: bool&
) {
    norm.clear();
    var seg_offs: i64[..4096] = [];
    var i: i64 = 1;
    while i <= decoded.len {
        var end = i;
        while end < decoded.len && decoded[end] != '/' {
            end += 1;
        }
        let seg_len = end - i;
        if seg_len == 0 {
            if end < decoded.len {
                norm.push('/');
                has_double_slash = true;
            }
        } else if seg_len == 1 && decoded[i] == '.' {
        } else if seg_len == 2 && decoded[i] == '.' && decoded[i + 1] == '.' {
            script_pop_segment(norm, seg_offs);
        } else {
            script_push_segment(norm, seg_offs, decoded[i..end]);
        }
        i = end + 1;
    }
    if norm.len == 0 {
        norm.push('/');
    } else if decoded.len > 1 && decoded[decoded.len - 1] == '/' {
        if norm[norm.len - 1] != '/' {
            norm.push('/');
        }
    }
}

fn normalize_script_request_path(
    raw_target: const u8[:],
    mount_prefix: const u8[:],
    out_rel: u8[..4096]&,
    has_double_slash: bool&
) -> ScriptPathStatus {
    out_rel.clear();
    has_double_slash = false;
    if raw_target.len > 8192 {
        return ScriptPathStatus.PathLimit;
    }
    var raw_len = raw_target.len;
    for idx in raw_target.len {
        if raw_target[idx] == '?' {
            raw_len = idx;
            break;
        }
    }
    if raw_len > 4096 {
        return ScriptPathStatus.PathLimit;
    }
    if raw_len == 0 {
        return ScriptPathStatus.InvalidPath;
    }
    var decoded: u8[..4096] = [];
    if !script_decode_path(raw_target[0..raw_len], decoded) {
        return ScriptPathStatus.InvalidPath;
    }
    var norm: u8[..4096] = [];
    script_normalize_dots(decoded, norm, has_double_slash);
    var mp_len = mount_prefix.len;
    if mp_len > 0 && mount_prefix[mp_len - 1] == '/' {
        mp_len -= 1;
    }
    if mp_len == 0 {
        for b in norm {
            out_rel.push(b);
        }
        return ScriptPathStatus.Valid;
    }
    if norm.len < mp_len {
        return ScriptPathStatus.OutsideMount;
    }
    if !request_env_bytes_equal(norm[0..mp_len], mount_prefix[0..mp_len]) {
        return ScriptPathStatus.OutsideMount;
    }
    if norm.len > mp_len && norm[mp_len] != '/' {
        return ScriptPathStatus.OutsideMount;
    }
    if norm.len == mp_len {
        out_rel.push('/');
    } else {
        for idx in mp_len..norm.len {
            out_rel.push(norm[idx]);
        }
    }
    return ScriptPathStatus.Valid;
}

fn next_script_segment_end(rel_path: const u8[:], prev_end: i64) -> i64 {
    if prev_end < 0 || prev_end >= rel_path.len || rel_path[prev_end] != '/' {
        return -1;
    }
    var depth: i64 = 0;
    for idx in 0..prev_end {
        if rel_path[idx] == '/' {
            depth += 1;
        }
    }
    if depth >= SCRIPT_PROBE_SEGMENTS_MAX {
        return -1;
    }
    var pos = prev_end + 1;
    if pos >= rel_path.len || rel_path[pos] == '/' {
        return -1;
    }
    while pos < rel_path.len && rel_path[pos] != '/' {
        pos += 1;
    }
    return pos;
}

fn encode_probe_relative_path(
    rel_slice: const u8[:],
    out: u8[..4096]&
) -> bool {
    out.clear();
    var extra: i64 = 0;
    for ch in rel_slice {
        if ch == '%' {
            extra += 2;
        }
    }
    if rel_slice.len + extra > 4096 {
        return false;
    }
    for ch in rel_slice {
        if ch == '%' {
            out.push('%');
            out.push('2');
            out.push('5');
        } else {
            out.push(ch);
        }
    }
    return true;
}

fn script_copy_slice(dst: u8[..4096]&, src: const u8[:]) -> bool {
    dst.clear();
    if src.len > 4096 {
        return false;
    }
    for b in src {
        dst.push(b);
    }
    return true;
}

fn split_script_path_info(
    mount_prefix: const u8[:],
    rel_path: const u8[:],
    split_pos: i64,
    raw_target: const u8[:],
    out: ScriptResolution&
) -> bool {
    if split_pos < 1 || split_pos > rel_path.len || rel_path[0] != '/' {
        return false;
    }
    if raw_target.len > 8192 || mount_prefix.len > 4096 {
        return false;
    }
    if !script_copy_slice(out.local_path, rel_path[1..split_pos]) {
        return false;
    }
    if !script_copy_slice(out.path_info, rel_path[split_pos..rel_path.len]) {
        return false;
    }
    if !script_copy_slice(out.mount_prefix, mount_prefix) {
        return false;
    }
    out.raw_target.clear();
    for b in raw_target {
        out.raw_target.push(b);
    }
    out.script_name.clear();
    var mp_len = mount_prefix.len;
    if mp_len > 0 && mount_prefix[mp_len - 1] == '/' {
        mp_len -= 1;
    }
    if mp_len + split_pos > 4096 {
        return false;
    }
    for idx in 0..mp_len {
        out.script_name.push(mount_prefix[idx]);
    }
    for idx in 0..split_pos {
        out.script_name.push(rel_path[idx]);
    }
    return true;
}

fn script_env_append_bytes(
    out_bytes: u8[..4096]&,
    src: const u8[:]
) -> i64 {
    if out_bytes.len + src.len > 4096 {
        return -1;
    }
    let start = out_bytes.len;
    for b in src {
        out_bytes.push(b);
    }
    return start;
}

fn script_env_remove_name(
    out_cmds: HeaderRewriteCommand[..64]&,
    out_bytes: const u8[:],
    name: const u8[:]
) {
    var i: i64 = 0;
    while i < out_cmds.len {
        let cmd = out_cmds[i];
        let cmd_name = out_bytes[cmd.name_start..cmd.name_start + cmd.name_bytes];
        if request_env_bytes_equal(cmd_name, name) {
            var j = i;
            while j + 1 < out_cmds.len {
                out_cmds[j] = out_cmds[j + 1];
                j += 1;
            }
            out_cmds.pop();
        } else {
            i += 1;
        }
    }
}

fn script_env_set_pair(
    out_cmds: HeaderRewriteCommand[..64]&,
    out_bytes: u8[..4096]&,
    name: const u8[:],
    val: const u8[:]
) {
    for i in 0..out_cmds.len {
        let cmd = out_cmds[i];
        let cmd_name = out_bytes[cmd.name_start..cmd.name_start + cmd.name_bytes];
        if request_env_bytes_equal(cmd_name, name) {
            let v_start = script_env_append_bytes(out_bytes, val);
            if v_start >= 0 {
                out_cmds[i].value_start = v_start;
                out_cmds[i].value_bytes = val.len;
            }
            return;
        }
    }
    if out_cmds.len >= 64 {
        return;
    }
    let n_start = script_env_append_bytes(out_bytes, name);
    if n_start < 0 {
        return;
    }
    let v_start = script_env_append_bytes(out_bytes, val);
    if v_start < 0 {
        return;
    }
    out_cmds.push(HeaderRewriteCommand {
        operation: HeaderRewrite.EnvSet,
        name_start: n_start,
        name_bytes: name.len,
        value_start: v_start,
        value_bytes: val.len,
    });
}

fn merge_extension_request_env(
    base: RequestEnvView,
    compiled: CompiledExtensionMap,
    entry: ExtensionHandlerEntry,
    out_cmds: HeaderRewriteCommand[..64]&,
    out_bytes: u8[..4096]&
) -> RequestEnvView {
    if entry.env_count == 0 {
        return base;
    }
    out_cmds.clear();
    out_bytes.clear();
    for cmd in base.commands {
        let name = base.bytes[cmd.name_start..cmd.name_start + cmd.name_bytes];
        let val = base.bytes[cmd.value_start..cmd.value_start + cmd.value_bytes];
        script_env_set_pair(out_cmds, out_bytes, name, val);
    }
    let end = entry.env_start + entry.env_count;
    for i in entry.env_start..end {
        let rule = compiled.env_rules[i];
        if rule.unset {
            let name = compiled.env_bytes[rule.name_off..rule.name_off + rule.name_len];
            script_env_remove_name(out_cmds, out_bytes, name);
        }
    }
    for i in entry.env_start..end {
        let rule = compiled.env_rules[i];
        if !rule.unset {
            let name = compiled.env_bytes[rule.name_off..rule.name_off + rule.name_len];
            let val = compiled.env_bytes[rule.val_off..rule.val_off + rule.val_len];
            script_env_set_pair(out_cmds, out_bytes, name, val);
        }
    }
    return RequestEnvView {
        commands: out_cmds[0..out_cmds.len],
        bytes: out_bytes[0..out_bytes.len],
    };
}
