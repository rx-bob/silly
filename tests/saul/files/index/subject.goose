namespace index_search_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

import cli.config;

const ACTIVE_FAULT: i64 = 0;

const FAULT_NONE: i64 = 0;
const FAULT_REVERSE_CANDIDATE_ORDER: i64 = 1;
const FAULT_PROBE_BEFORE_SLASH_REDIRECT: i64 = 2;
const FAULT_SERVE_DIRECTORY_CANDIDATE: i64 = 3;
const FAULT_FOLLOW_SYMLINK_CANDIDATE: i64 = 4;
const FAULT_EMPTY_LIST_FALLS_BACK_TO_DEFAULT: i64 = 5;
const FAULT_CHILD_OVERRIDE_LEAKS_TO_SIBLING: i64 = 6;
const FAULT_PROBE_ON_REGULAR_FILE: i64 = 7;
const FAULT_IGNORE_DIRLISTING_FALLBACK: i64 = 8;

root struct IndexSubject {
    fault: i64 = FAULT_NONE,
    global_list: silly::IndexList = silly::index_list_empty(),
    child_list: silly::IndexList = silly::index_list_empty(),
    sibling_list: silly::IndexList = silly::index_list_empty(),
    child_customized: bool = false,
    child_dirlist: bool = false,
    fs_1: i64 = 0,
    fs_2: i64 = 0,
    fs_3: i64 = 0,
    last_outcome: i64 = 0,
    last_served: i64 = 0,
    last_probes: i64 = 0,
    last_head: bool = false,
}

fn cand_name(id: i64) -> const u8[:] {
    if id == 1 {
        return "index.html";
    }
    if id == 2 {
        return "index.htm";
    }
    if id == 3 {
        return "index.txt";
    }
    return "";
}

fn cand_id(name: const u8[:]) -> i64 {
    if name == "index.html" {
        return 1;
    }
    if name == "index.htm" {
        return 2;
    }
    if name == "index.txt" {
        return 3;
    }
    return 0;
}

fn init_subject(s: IndexSubject&, fault: i64) {
    s.fault = fault;
    s.global_list = silly::index_list_empty();
    let _ = silly::index_list_add(s.global_list, "index.html");
    let _ = silly::index_list_add(s.global_list, "index.htm");
    s.child_list = silly::index_list_clone(s.global_list);
    s.sibling_list = silly::index_list_clone(s.global_list);
}

fn append_yaml_list(out: u8[>..]&, list: const silly::IndexList&) {
    out.append("[");
    for i in list.entries.len {
        if i > 0 {
            out.append(", ");
        }
        out.append("\"");
        out.append(list.entries[i].name);
        out.append("\"");
    }
    out.append("]");
}

fn verify_config_parity(s: IndexSubject&) {
    var yaml: u8[>..] = [];
    yaml.append("listen: 8080\n");
    yaml.append("file.index: ");
    append_yaml_list(yaml, s.global_list);
    yaml.append("\nhosts:\n");
    yaml.append("  \"child.test:8080\":\n");
    if s.child_customized {
        yaml.append("    file.index: ");
        append_yaml_list(yaml, s.child_list);
        yaml.append("\n");
    }
    yaml.append("    paths:\n      \"/\":\n        file.dir: /tmp\n");
    yaml.append("  \"sibling.test:8080\":\n");
    yaml.append("    paths:\n      \"/\":\n        file.dir: /tmp\n");

    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("saul.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.actions.len == 2);
}

fn build_list(len: i64, c0: i64, c1: i64, out: silly::IndexList&) -> bool {
    if len < 0 || len > 2 {
        return false;
    }
    if len >= 1 && (c0 < 1 || c0 > 3) {
        return false;
    }
    if len == 2 && (c1 < 1 || c1 > 3) {
        return false;
    }
    silly::index_list_clear(out);
    if len >= 1 {
        if silly::index_list_add(out, cand_name(c0)) != silly::IndexError.None {
            return false;
        }
    }
    if len == 2 {
        if silly::index_list_add(out, cand_name(c1)) != silly::IndexError.None {
            return false;
        }
    }
    return true;
}

fn set_global_index(s: IndexSubject&, len: i64, c0: i64, c1: i64) -> bool {
    var next = silly::index_list_empty();
    if !build_list(len, c0, c1, next) {
        return false;
    }
    s.global_list = silly::index_list_clone(next);
    s.child_list = silly::index_list_clone(next);
    s.sibling_list = silly::index_list_clone(next);
    s.child_customized = false;
    verify_config_parity(s);
    return true;
}

fn set_child_index(s: IndexSubject&, len: i64, c0: i64, c1: i64) -> bool {
    var next = silly::index_list_empty();
    if !build_list(len, c0, c1, next) {
        return false;
    }
    s.child_list = silly::index_list_clone(next);
    s.child_customized = true;
    if s.fault == FAULT_CHILD_OVERRIDE_LEAKS_TO_SIBLING {
        s.sibling_list = silly::index_list_clone(next);
    }
    verify_config_parity(s);
    return true;
}

fn set_child_dirlist(s: IndexSubject&, enabled: bool) -> bool {
    s.child_dirlist = enabled;
    return true;
}

fn set_fs(s: IndexSubject&, k1: i64, k2: i64, k3: i64) -> bool {
    if k1 < 0 || k1 > 3 || k2 < 0 || k2 > 3 || k3 < 0 || k3 > 3 {
        return false;
    }
    s.fs_1 = k1;
    s.fs_2 = k2;
    s.fs_3 = k3;
    return true;
}

fn fs_kind(s: IndexSubject&, id: i64) -> i64 {
    if id == 1 {
        return s.fs_1;
    }
    if id == 2 {
        return s.fs_2;
    }
    if id == 3 {
        return s.fs_3;
    }
    return 0;
}

fn probe_list(s: IndexSubject&, list: const silly::IndexList&, dirlist: bool, is_head: bool) {
    var eff = silly::index_list_clone(list);
    if eff.entries.len == 0 && s.fault == FAULT_EMPTY_LIST_FALLS_BACK_TO_DEFAULT {
        let _ = silly::index_list_add(eff, "index.html");
        let _ = silly::index_list_add(eff, "index.htm");
    }
    s.last_probes = 0;
    s.last_served = 0;
    s.last_head = is_head;
    var n = eff.entries.len;
    for step in n {
        let idx = if s.fault == FAULT_REVERSE_CANDIDATE_ORDER {
            n - 1 - step
        } else {
            step
        };
        var cand_path: u8[..4096] = [];
        let ok = silly::index_build_candidate_path(cand_path, "/", eff.entries[idx].name);
        assert(ok);
        s.last_probes += 1;
        let id = cand_id(eff.entries[idx].name);
        let k = fs_kind(s, id);
        let matched = k == 1
            || (s.fault == FAULT_SERVE_DIRECTORY_CANDIDATE && k == 2)
            || (s.fault == FAULT_FOLLOW_SYMLINK_CANDIDATE && k == 3);
        if matched {
            s.last_outcome = 2;
            s.last_served = id;
            return;
        }
    }
    if dirlist && s.fault != FAULT_IGNORE_DIRLISTING_FALLBACK {
        s.last_outcome = 3;
    } else {
        s.last_outcome = 4;
    }
}

fn request_child(s: IndexSubject&, is_dir: bool, has_slash: bool, is_head: bool) -> bool {
    if !is_dir {
        s.last_outcome = 5;
        s.last_served = 0;
        s.last_probes = if s.fault == FAULT_PROBE_ON_REGULAR_FILE {
            1
        } else {
            0
        };
        s.last_head = is_head;
        return true;
    }
    if !has_slash && s.fault != FAULT_PROBE_BEFORE_SLASH_REDIRECT {
        s.last_outcome = 1;
        s.last_served = 0;
        s.last_probes = 0;
        s.last_head = is_head;
        return true;
    }
    probe_list(s, s.child_list, s.child_dirlist, is_head);
    return true;
}

fn request_sibling_dir(s: IndexSubject&) -> bool {
    probe_list(s, s.sibling_list, false, false);
    return true;
}

fn list_slot(list: const silly::IndexList&, idx: i64) -> i64 {
    if idx < list.entries.len {
        return cand_id(list.entries[idx].name);
    }
    return 0;
}

fn snapshot(s: IndexSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{");
    }
    out.append(str("\"g_len\":", s.global_list.entries.len));
    out.append(str(",\"g_c0\":", list_slot(s.global_list, 0)));
    out.append(str(",\"g_c1\":", list_slot(s.global_list, 1)));
    out.append(str(",\"c_len\":", s.child_list.entries.len));
    out.append(str(",\"c_c0\":", list_slot(s.child_list, 0)));
    out.append(str(",\"c_c1\":", list_slot(s.child_list, 1)));
    out.append(",\"c_dirlist\":");
    out.append(if s.child_dirlist {
        "true"
    } else {
        "false"
    });
    out.append(str(",\"s_len\":", s.sibling_list.entries.len));
    out.append(str(",\"s_c0\":", list_slot(s.sibling_list, 0)));
    out.append(str(",\"s_c1\":", list_slot(s.sibling_list, 1)));
    out.append(str(",\"fs_1\":", s.fs_1));
    out.append(str(",\"fs_2\":", s.fs_2));
    out.append(str(",\"fs_3\":", s.fs_3));
    out.append(str(",\"last_outcome\":", s.last_outcome));
    out.append(str(",\"last_served\":", s.last_served));
    out.append(str(",\"last_probes\":", s.last_probes));
    out.append(",\"last_head\":");
    out.append(if s.last_head {
        "true"
    } else {
        "false"
    });
    out.append("}}");
    return out;
}
