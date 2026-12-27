namespace custom_handler_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

import cli.config;

const ACTIVE_FAULT: i64 = 0;
const FAULT_NONE: i64 = 0;
const FAULT_DEFAULT_BEATS_EXACT: i64 = 1;
const FAULT_CHILD_LEAKS_SIBLING: i64 = 2;
const FAULT_MIME_KEEPS_DYNAMIC: i64 = 3;
const FAULT_MISSING_LEADING_SLASH: i64 = 4;
const FAULT_TRAILING_SLASH_EMPTY: i64 = 5;
const FAULT_FOLLOW_SYMLINK: i64 = 6;
const FAULT_STATIC_PREFIX_DYNAMIC: i64 = 7;
const FAULT_DYNAMIC_POST_405: i64 = 8;
const FAULT_PROBE_WHEN_DISABLED: i64 = 9;
const FAULT_EXT_ENV_IGNORED: i64 = 10;
struct PrecedenceSubject {
    fault: i64 = FAULT_NONE,
    g_map: silly::ExtensionHandlerMap = silly::extension_handler_map_empty(),
    h_map: silly::ExtensionHandlerMap = silly::extension_handler_map_empty(),
    p_map: silly::ExtensionHandlerMap = silly::extension_handler_map_empty(),
    s_map: silly::ExtensionHandlerMap = silly::extension_handler_map_empty(),
    p_env: i64 = 0,
    p_ext_env: i64 = 0,
    last_kind: i64 = 0,
    last_has_dynamic: bool = false,
    last_env: i64 = 0,
}
struct SplitSubject {
    fault: i64 = FAULT_NONE,
    has_dynamic: bool = false,
    last_outcome: i64 = 0,
    last_path_info: i64 = 0,
    last_probes: i64 = 0,
    last_sidecars_allowed: bool = false,
}
fn sel_str(selector: i64) -> const u8[:] {
    if selector == 1 {
        return ".php";
    }
    if selector == 2 {
        return ".note";
    }
    if selector == 3 {
        return "default";
    }
    return "";
}

fn kind_to_nat(k: silly::ExtensionHandlerKind) -> i64 {
    if k == silly::ExtensionHandlerKind.StaticMedia {
        return 1;
    }
    if k == silly::ExtensionHandlerKind.Dynamic {
        return 2;
    }
    return 0;
}

fn map_slot_kind(map: silly::ExtensionHandlerMap&, selector: i64) -> i64 {
    let compiled = silly::extension_handler_map_compile(map);
    let res = silly::extension_lookup_suffix(compiled, sel_str(selector));
    if !res.found {
        return 0;
    }
    if selector != 3 && res.is_default {
        return 0;
    }
    return kind_to_nat(res.kind);
}

fn apply_rule(map: silly::ExtensionHandlerMap&, selector: i64, kind: i64) {
    let sel = sel_str(selector);
    if kind == 0 {
        let _ = silly::extension_handler_remove(map, sel);
        return;
    }
    if kind == 1 {
        let _ = silly::extension_handler_add_static(map, sel, "text/plain");
        return;
    }
    let _ = silly::extension_handler_add_dynamic(map, sel, 10);
}

fn effective_kind(s: PrecedenceSubject&, selector: i64) -> i64 {
    let pk = map_slot_kind(s.p_map, selector);
    if pk != 0 {
        return pk;
    }
    let hk = map_slot_kind(s.h_map, selector);
    if hk != 0 {
        return hk;
    }
    return map_slot_kind(s.g_map, selector);
}

fn verify_config_parity(selector: i64, kind: i64) -> bool {
    var yaml: u8[>..] = [];
    var cfg = standalone::Config {
    };
    yaml.append("listen: 8080\n");
    if selector == 0 || selector > 3 || kind > 2 {
        yaml.append("file.custom-handler: {extension: bad, silly.file: text/plain}\n");
        let parsed = standalone::parse_config("saul.conf", yaml, cfg);
        return !parsed.ok;
    }
    yaml.append("file.custom-handler: {extension: .php, silly.file: text/plain}\n");
    yaml.append("hosts:\n  \"a.test:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n");
    let parsed = standalone::parse_config("saul.conf", yaml, cfg);
    return parsed.ok;
}

fn read_env_state(view: const silly::RequestEnvView&) -> i64 {
    var i: i64 = view.commands.len;
    while i > 0 {
        i -= 1;
        let cmd = view.commands[i];
        let name = view.bytes[cmd.name_start..cmd.name_start + cmd.name_bytes];
        if name == "APP_ENV" {
            if cmd.operation == silly::HeaderRewrite.Unset {
                return 0;
            }
            let val = view.bytes[cmd.value_start..cmd.value_start + cmd.value_bytes];
            if val == "ext" {
                return 2;
            }
            if val == "path" {
                return 1;
            }
        }
    }
    return 0;
}

fn compute_env(s: PrecedenceSubject&) -> i64 {
    if s.fault == FAULT_EXT_ENV_IGNORED {
        return s.p_env;
    }
    var base_cmds: silly::HeaderRewriteCommand[..8] = [];
    var base_bytes: u8[..64] = [];
    if s.p_env == 1 {
        base_bytes.append("APP_ENVpath");
        base_cmds.append([silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.Set,
            name_start: 0,
            name_bytes: 7,
            value_start: 7,
            value_bytes: 4,
        }]);
    }
    let base_env = silly::RequestEnvView {
        commands: base_cmds,
        bytes: base_bytes,
    };
    if s.p_ext_env == 0 {
        return read_env_state(base_env);
    }
    var emap = silly::extension_handler_map_empty();
    let _ = silly::extension_handler_add_dynamic(emap, ".php", 10);
    if s.p_ext_env == 1 {
        let _ = silly::extension_handler_add_env(emap, ".php", false, "APP_ENV", "ext");
    } else {
        let _ = silly::extension_handler_add_env(emap, ".php", true, "APP_ENV", "");
    }
    let compiled = silly::extension_handler_map_compile(emap);
    let looked = silly::extension_lookup_path(compiled, "/app.php");
    if !looked.found || compiled.entries.len == 0 {
        return 0;
    }
    var cmds: silly::HeaderRewriteCommand[..64] = [];
    var bytes: u8[..4096] = [];
    let merged = silly::merge_extension_request_env(
        base_env,
        compiled,
        compiled.entries[0],
        cmds,
        bytes,
    );
    return read_env_state(merged);
}

fn set_rule(s: PrecedenceSubject&, scope: i64, selector: i64, kind: i64) -> bool {
    if scope < 0 || scope > 3 || selector < 1 || selector > 3 || kind < 0 || kind > 2 {
        assert(verify_config_parity(selector, kind));
        return false;
    }
    if scope == 0 {
        apply_rule(s.g_map, selector, kind);
    } else if scope == 1 {
        apply_rule(s.h_map, selector, kind);
    } else if scope == 2 {
        apply_rule(s.p_map, selector, kind);
        if s.fault == FAULT_CHILD_LEAKS_SIBLING {
            apply_rule(s.s_map, selector, kind);
        }
        s.last_has_dynamic = effective_kind(s, 1) == 2
            || effective_kind(s, 2) == 2
            || effective_kind(s, 3) == 2;
    } else {
        apply_rule(s.s_map, selector, kind);
    }
    return true;
}

fn mime_clear(s: PrecedenceSubject&, scope: i64, selector: i64) -> bool {
    if scope < 0 || scope > 3 || selector < 1 || selector > 2 {
        return false;
    }
    if s.fault == FAULT_MIME_KEEPS_DYNAMIC {
        return true;
    }
    if scope == 0 {
        apply_rule(s.g_map, selector, 1);
    } else if scope == 1 {
        apply_rule(s.h_map, selector, 1);
    } else if scope == 2 {
        apply_rule(s.p_map, selector, 1);
    } else {
        apply_rule(s.s_map, selector, 1);
    }
    return true;
}

fn set_path_env(s: PrecedenceSubject&, val: i64) -> bool {
    if val < 0 || val > 1 {
        return false;
    }
    s.p_env = val;
    s.last_env = compute_env(s);
    return true;
}

fn set_ext_env(s: PrecedenceSubject&, val: i64) -> bool {
    if val < 0 || val > 2 {
        return false;
    }
    s.p_ext_env = val;
    s.last_env = compute_env(s);
    return true;
}

fn resolve_path(s: PrecedenceSubject&, selector: i64) -> bool {
    if selector < 1 || selector > 3 {
        return false;
    }
    if s.fault == FAULT_DEFAULT_BEATS_EXACT && selector != 3 {
        let dk = effective_kind(s, 3);
        if dk != 0 {
            s.last_kind = dk;
            s.last_env = compute_env(s);
            return true;
        }
    }
    let ek = effective_kind(s, selector);
    if ek != 0 {
        s.last_kind = ek;
    } else {
        s.last_kind = effective_kind(s, 3);
    }
    s.last_env = compute_env(s);
    return true;
}

fn append_map_slots(out: u8[>..]&, prefix: const u8[:], map: silly::ExtensionHandlerMap&) {
    out.append(str("\"", prefix, "_php\":", map_slot_kind(map, 1)));
    out.append(str(",\"", prefix, "_note\":", map_slot_kind(map, 2)));
    out.append(str(",\"", prefix, "_def\":", map_slot_kind(map, 3)));
}

fn bool_str(b: bool) -> const u8[:] {
    if b {
        return "true";
    }
    return "false";
}

fn snapshot_precedence(s: PrecedenceSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{");
    }
    append_map_slots(out, "g", s.g_map);
    out.append(",");
    append_map_slots(out, "h", s.h_map);
    out.append(",");
    append_map_slots(out, "p", s.p_map);
    out.append(str(",\"p_env\":", s.p_env));
    out.append(str(",\"p_ext_env\":", s.p_ext_env));
    out.append(",");
    append_map_slots(out, "s", s.s_map);
    out.append(str(",\"last_kind\":", s.last_kind));
    out.append(",\"last_has_dynamic\":");
    out.append(bool_str(s.last_has_dynamic));
    out.append(str(",\"last_env\":", s.last_env));
    out.append("}}");
    return out;
}

fn set_dynamic(s: SplitSubject&, enabled: bool) -> bool {
    s.has_dynamic = enabled;
    return true;
}

fn ensure_tree() -> const u8[:] {
    let dir = "/tmp/silly_saul_custom_handler_tree";
    let _ = make_dir(dir);
    let _ = make_dir(str(dir, "/dir.php"));
    let _ = make_dir(str(dir, "/sub"));
    let _ = write_file(str(dir, "/app.php"), "<?php");
    let _ = write_file(str(dir, "/static.css"), "body{}");
    let _ = write_file(str(dir, "/dir.php/inside.txt"), "hi");
    let _ = write_file(str(dir, "/sub/index.php"), "<?php");
    let _ = write_file(str(dir, "/app.php.gz"), "gz");
    return dir;
}

fn split_form_path_info(form: i64, fault: i64) -> i64 {
    var norm: u8[..4096] = [];
    var raw = "/app.php/foo/bar";
    if form == 0 {
        raw = "/app.php";
    } else if form == 1 {
        raw = "/app.php/";
    }
    var has_ds: bool = false;
    let status = silly::normalize_script_request_path(raw, "/", norm, has_ds);
    if has_ds || norm.len == 0 || status == silly::ScriptPathStatus.PathLimit {
        return 0;
    }
    let seg_end = silly::next_script_segment_end(norm, 0);
    var probe_rel: u8[..4096] = [];
    let _ = silly::encode_probe_relative_path(norm[0..seg_end], probe_rel);
    var res = silly::ScriptResolution {
    };
    if !silly::split_script_path_info("/", norm, seg_end, raw, res) {
        return 0;
    }
    if res.path_info.len == 0 {
        return 0;
    }
    if res.path_info == "/" {
        if fault == FAULT_TRAILING_SLASH_EMPTY {
            return 0;
        }
        return 1;
    }
    if fault == FAULT_MISSING_LEADING_SLASH {
        return 0;
    }
    return 2;
}

fn disabled_probe(s: SplitSubject&) -> i64 {
    if !s.has_dynamic && s.fault == FAULT_PROBE_WHEN_DISABLED {
        return 1;
    }
    return 0;
}

const PROBE_TARGETS = ["missing.php", "app.php", "static.css", "missing.php", "dir.php", "sub/index.php", "link.php"];

fn probe_tree_file(entry: i64) -> bool {
    let target = PROBE_TARGETS[entry];
    let root_res = silly::open_file_root(ensure_tree());
    if !root_res.ok {
        return false;
    }
    let opened = silly::open_file(silly::FileExecutor {
    }, root_res.root, target);
    if opened.ok {
        let _ = silly::close_file(opened.file);
    }
    let _ = silly::close_file_root(root_res.root);
    return opened.ok;
}

fn dispatch_bad_form(s: SplitSubject&, form: i64) -> bool {
    if form == 3 || form == 5 {
        s.last_outcome = 6;
        s.last_path_info = 0;
        s.last_probes = disabled_probe(s);
        s.last_sidecars_allowed = false;
        return true;
    }
    return false;
}

fn dispatch_special(s: SplitSubject&, entry: i64, form: i64, method: i64) -> bool {
    if entry == 6 {
        let ok = probe_tree_file(entry);
        s.last_outcome = if s.fault == FAULT_FOLLOW_SYMLINK {
            1
        } else if !ok {
            5
        } else {
            5
        };
        s.last_probes = disabled_probe(s);
        return true;
    }
    if entry == 3 && form == 6 {
        s.last_outcome = 3;
        s.last_probes = disabled_probe(s);
        return true;
    }
    if entry == 4 && form == 2 {
        s.last_outcome = 4;
        s.last_probes = if s.has_dynamic || s.fault == FAULT_PROBE_WHEN_DISABLED {
            1
        } else {
            0
        };
        return true;
    }
    if entry == 2 {
        if form == 2 {
            s.last_outcome = if s.fault == FAULT_STATIC_PREFIX_DYNAMIC {
                1
            } else {
                4
            };
        } else if method == 2 {
            s.last_outcome = 7;
        } else {
            s.last_outcome = 2;
            s.last_sidecars_allowed = true;
        }
        s.last_probes = disabled_probe(s);
        return true;
    }
    return false;
}

fn dispatch_entry(s: SplitSubject&, entry: i64, form: i64, method: i64) {
    if dispatch_special(s, entry, form, method) {
        return;
    }
    if (entry == 1 || entry == 5) && s.has_dynamic {
        if method == 2 && s.fault == FAULT_DYNAMIC_POST_405 {
            s.last_outcome = 7;
        } else {
            s.last_outcome = 1;
        }
        s.last_path_info = if entry == 5 {
            0
        } else {
            split_form_path_info(form, s.fault)
        };
        s.last_probes = 1;
        return;
    }
    s.last_outcome = 4;
    s.last_probes = if s.has_dynamic || s.fault == FAULT_PROBE_WHEN_DISABLED {
        1
    } else {
        0
    };
}

fn dispatch(s: SplitSubject&, entry: i64, form: i64, method: i64) -> bool {
    if entry < 0 || entry > 7 || form < 0 || form > 7 || method < 0 || method > 2 {
        return false;
    }
    if dispatch_bad_form(s, form) {
        return true;
    }
    s.last_path_info = 0;
    s.last_sidecars_allowed = false;
    dispatch_entry(s, entry, form, method);
    return true;
}

fn snapshot_split(s: SplitSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{");
    }
    out.append("\"has_dynamic\":");
    out.append(bool_str(s.has_dynamic));
    out.append(str(",\"last_outcome\":", s.last_outcome));
    out.append(str(",\"last_path_info\":", s.last_path_info));
    out.append(str(",\"last_probes\":", s.last_probes));
    out.append(",\"last_sidecars_allowed\":");
    out.append(bool_str(s.last_sidecars_allowed));
    out.append("}}");
    return out;
}
