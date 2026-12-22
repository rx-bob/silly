namespace mime_database_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import std;

import cli.config;

const ACTIVE_FAULT: i64 = 0;

const FAULT_NONE: i64 = 0;
const FAULT_SETTYPES_KEEPS_INHERITED: i64 = 1;
const FAULT_REMOVETYPES_NOOP: i64 = 2;
const FAULT_CHILD_LEAKS_TO_SIBLING: i64 = 3;
const FAULT_FALLBACK_IGNORES_SETDEFAULT: i64 = 4;
const FAULT_CASE_SENSITIVE_LOOKUP: i64 = 5;
const FAULT_DROP_PRIORITY_METADATA: i64 = 6;
const FAULT_DROP_COMPRESSIBLE_METADATA: i64 = 7;
const FAULT_SETTYPES_CLOBBERS_DEFAULT_TYPE: i64 = 8;

root struct MimeSubject {
    fault: i64 = FAULT_NONE,
    global_map: silly::MimeMap = silly::mime_map_default(),
    child_map: silly::MimeMap = silly::mime_map_default(),
    sibling_map: silly::MimeMap = silly::mime_map_default(),
    global_yaml: u8[>..] = [],
    child_yaml: u8[>..] = [],
    sibling_yaml: u8[>..] = [],
    last_matched: bool = false,
    last_media: i64 = 0,
    last_comp: bool = false,
    last_pri: i64 = 0,
}

fn slot_ext(slot: i64, upper: bool) -> const u8[:] {
    if slot == 0 {
        if upper {
            return "HTML";
        }
        return "html";
    }
    if upper {
        return "TXT";
    }
    return "txt";
}

fn slot_path(slot: i64, upper: bool) -> const u8[:] {
    if slot == 0 {
        if upper {
            return "/index.HTML";
        }
        return "/index.html";
    }
    if upper {
        return "/note.TXT";
    }
    return "/note.txt";
}

fn media_str(media: i64) -> const u8[:] {
    if media == 1 {
        return "text/html";
    }
    if media == 2 {
        return "text/plain";
    }
    if media == 3 {
        return "application/json";
    }
    if media == 4 {
        return "text/css";
    }
    if media == 5 {
        return "application/javascript";
    }
    if media == 10 {
        return "application/octet-stream";
    }
    return "";
}

fn media_id(mt: const u8[:]) -> i64 {
    if mt == "text/html" {
        return 1;
    }
    if mt == "text/plain" {
        return 2;
    }
    if mt == "application/json" {
        return 3;
    }
    if mt == "text/css" {
        return 4;
    }
    if mt == "application/javascript" {
        return 5;
    }
    if mt == "application/octet-stream" {
        return 10;
    }
    return 0;
}

fn pri_str(pri: i64) -> const u8[:] {
    if pri == 0 {
        return "normal";
    }
    if pri == 1 {
        return "highest";
    }
    return "normal";
}

fn comp_str(comp: bool) -> const u8[:] {
    if comp {
        return "ON";
    }
    return "OFF";
}

fn bstr(b: bool) -> const u8[:] {
    if b {
        return "true";
    }
    return "false";
}

fn pri_id(p: silly::MimePriority) -> i64 {
    if p == silly::MimePriority.Highest {
        return 1;
    }
    return 0;
}

fn append_yaml(buf: u8[>..]&, line: const u8[:]) {
    for i in line.len {
        buf.append([line[i]]);
    }
}

fn make_attrs(s: MimeSubject&, comp: bool, pri: i64) -> silly::MimeAttributes {
    var actual_comp = comp;
    if s.fault == FAULT_DROP_COMPRESSIBLE_METADATA {
        actual_comp = false;
    }
    var actual_pri = pri;
    if s.fault == FAULT_DROP_PRIORITY_METADATA {
        actual_pri = 0;
    }
    var p = silly::MimePriority.Normal;
    if actual_pri == 1 {
        p = silly::MimePriority.Highest;
    }
    return silly::MimeAttributes {
        priority: p,
        is_compressible: actual_comp,
    };
}

fn verify_standalone_parity(s: MimeSubject&) {
    if s.fault != FAULT_NONE {
        return;
    }
    var yaml: u8[>..] = [];
    append_yaml(yaml, "listen: { host: 127.0.0.1, port: 8080 }\n");
    append_yaml(yaml, s.global_yaml[..]);
    append_yaml(yaml, "hosts:\n");
    append_yaml(yaml, "  \"child.local:8080\":\n");
    append_yaml(yaml, s.child_yaml[..]);
    append_yaml(yaml, "    paths:\n");
    append_yaml(yaml, "      \"/\":\n");
    append_yaml(yaml, "        file.dir: .\n");
    append_yaml(yaml, "  \"sibling.local:8080\":\n");
    append_yaml(yaml, s.sibling_yaml[..]);
    append_yaml(yaml, "    paths:\n");
    append_yaml(yaml, "      \"/\":\n");
    append_yaml(yaml, "        file.dir: .\n");

    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("saul.yaml", yaml[..], cfg);
    assert(res.ok);
    assert(cfg.hosts.len == 2);

    let c_act = cfg.paths[cfg.hosts[0].path_start].action_start;
    let s_act = cfg.paths[cfg.hosts[1].path_start].action_start;
    let c_id = cfg.actions[c_act].mime_map_id;
    let s_id = cfg.actions[s_act].mime_map_id;
    assert(c_id >= 0);
    assert(c_id < cfg.mime_maps.len);
    assert(s_id >= 0);
    assert(s_id < cfg.mime_maps.len);

    let c_span = cfg.mime_maps[c_id];
    let s_span = cfg.mime_maps[s_id];
    let cfg_c = silly::CompiledMimeMap {
        entries: cfg.mime_entries[c_span.entry_start..c_span.entry_start + c_span.entry_count],
        default_type: c_span.default_type[..],
        default_attributes: c_span.default_attributes,
    };
    let cfg_s = silly::CompiledMimeMap {
        entries: cfg.mime_entries[s_span.entry_start..s_span.entry_start + s_span.entry_count],
        default_type: s_span.default_type[..],
        default_attributes: s_span.default_attributes,
    };

    let c_comp = silly::mime_map_compile(s.child_map);
    let s_comp = silly::mime_map_compile(s.sibling_map);

    assert(silly::mime_map_equal(c_comp, cfg_c));
    assert(silly::mime_map_equal(s_comp, cfg_s));
}

fn global_add(s: MimeSubject&, slot: i64, media: i64, comp: bool, pri: i64) -> bool {
    if slot > 1 || media < 1 {
        return false;
    }
    let ext = slot_ext(slot, false);
    let mt = media_str(media);
    let attrs = make_attrs(s, comp, pri);
    assert(silly::mime_map_add_with_attributes(s.global_map, ext, mt, attrs) == silly::MimeError.None);
    assert(silly::mime_map_add_with_attributes(s.child_map, ext, mt, attrs) == silly::MimeError.None);
    assert(silly::mime_map_add_with_attributes(s.sibling_map, ext, mt, attrs) == silly::MimeError.None);
    append_yaml(s.global_yaml, str("file.mime.addtypes: { \"", mt, "\": { extensions: [", ext,
        "], is_compressible: ", comp_str(comp), ", priority: ", pri_str(pri), " } }\n"));
    verify_standalone_parity(s);
    return true;
}

fn child_add(s: MimeSubject&, slot: i64, media: i64, comp: bool, pri: i64) -> bool {
    if slot > 1 || media < 1 {
        return false;
    }
    let ext = slot_ext(slot, false);
    let mt = media_str(media);
    let attrs = make_attrs(s, comp, pri);
    assert(silly::mime_map_add_with_attributes(s.child_map, ext, mt, attrs) == silly::MimeError.None);
    if s.fault == FAULT_CHILD_LEAKS_TO_SIBLING {
        assert(silly::mime_map_add_with_attributes(s.sibling_map, ext, mt, attrs) == silly::MimeError.None);
    }
    append_yaml(s.child_yaml, str("    file.mime.addtypes: { \"", mt, "\": { extensions: [", ext,
        "], is_compressible: ", comp_str(comp), ", priority: ", pri_str(pri), " } }\n"));
    verify_standalone_parity(s);
    return true;
}

fn child_remove(s: MimeSubject&, slot: i64) -> bool {
    if slot > 1 {
        return false;
    }
    let ext = slot_ext(slot, false);
    if s.fault != FAULT_REMOVETYPES_NOOP {
        let _ = silly::mime_map_remove(s.child_map, ext);
    }
    if s.fault == FAULT_CHILD_LEAKS_TO_SIBLING {
        let _ = silly::mime_map_remove(s.sibling_map, ext);
    }
    append_yaml(s.child_yaml, str("    file.mime.removetypes: [", ext, "]\n"));
    verify_standalone_parity(s);
    return true;
}

fn child_settypes(s: MimeSubject&, slot: i64, media: i64, comp: bool, pri: i64) -> bool {
    if slot > 1 || media < 1 {
        return false;
    }
    let ext = slot_ext(slot, false);
    let mt = media_str(media);
    let attrs = make_attrs(s, comp, pri);
    if s.fault != FAULT_SETTYPES_KEEPS_INHERITED {
        silly::mime_map_clear(s.child_map);
    }
    if s.fault == FAULT_SETTYPES_CLOBBERS_DEFAULT_TYPE {
        let _ = silly::mime_map_set_default_type(s.child_map, "application/octet-stream");
    }
    assert(silly::mime_map_add_with_attributes(s.child_map, ext, mt, attrs) == silly::MimeError.None);
    append_yaml(s.child_yaml, str("    file.mime.settypes: { \"", mt, "\": { extensions: [", ext,
        "], is_compressible: ", comp_str(comp), ", priority: ", pri_str(pri), " } }\n"));
    verify_standalone_parity(s);
    return true;
}

fn child_setdefault(s: MimeSubject&, media: i64, comp: bool, pri: i64) -> bool {
    if media < 1 {
        return false;
    }
    let mt = media_str(media);
    let attrs = make_attrs(s, comp, pri);
    if s.fault != FAULT_FALLBACK_IGNORES_SETDEFAULT {
        assert(silly::mime_map_set_default_type_with_attributes(s.child_map, mt, attrs) == silly::MimeError.None);
    }
    append_yaml(s.child_yaml, str("    file.mime.setdefaulttype: \"", mt, "\"\n"));
    return true;
}

fn lookup_child(s: MimeSubject&, slot: i64, upper: bool) -> bool {
    if slot > 1 {
        return false;
    }
    let compiled = silly::mime_map_compile(s.child_map);
    if s.fault == FAULT_CASE_SENSITIVE_LOOKUP && upper {
        s.last_matched = false;
        s.last_media = media_id(compiled.default_type);
        s.last_comp = compiled.default_attributes.is_compressible;
        s.last_pri = pri_id(compiled.default_attributes.priority);
        return true;
    }
    let res = silly::mime_lookup_path(compiled, slot_path(slot, upper));
    s.last_matched = res.matched;
    s.last_media = media_id(res.media_type);
    s.last_comp = res.attributes.is_compressible;
    s.last_pri = pri_id(res.attributes.priority);
    return true;
}

fn lookup_sibling(s: MimeSubject&, slot: i64) -> bool {
    if slot > 1 {
        return false;
    }
    let compiled = silly::mime_map_compile(s.sibling_map);
    let res = silly::mime_lookup_path(compiled, slot_path(slot, false));
    s.last_matched = res.matched;
    s.last_media = media_id(res.media_type);
    s.last_comp = res.attributes.is_compressible;
    s.last_pri = pri_id(res.attributes.priority);
    return true;
}

struct SlotSnap {
    media: i64 = 0,
    comp: bool = false,
    pri: i64 = 0,
}

fn snap_slot(compiled: silly::CompiledMimeMap, slot: i64) -> SlotSnap {
    let res = silly::mime_lookup_ext(compiled, slot_ext(slot, false));
    if !res.matched {
        return SlotSnap {
        };
    }
    return SlotSnap {
        media: media_id(res.media_type),
        comp: res.attributes.is_compressible,
        pri: pri_id(res.attributes.priority),
    };
}

fn snap_def(compiled: silly::CompiledMimeMap) -> SlotSnap {
    return SlotSnap {
        media: media_id(compiled.default_type),
        comp: compiled.default_attributes.is_compressible,
        pri: pri_id(compiled.default_attributes.priority),
    };
}

fn snapshot(s: MimeSubject&, accepted: bool) -> u8[>..] {
    let g = silly::mime_map_compile(s.global_map);
    let c = silly::mime_map_compile(s.child_map);
    let sb = silly::mime_map_compile(s.sibling_map);

    let g0 = snap_slot(g, 0);
    let g1 = snap_slot(g, 1);
    let gd = snap_def(g);

    let c0 = snap_slot(c, 0);
    let c1 = snap_slot(c, 1);
    let cd = snap_def(c);

    let s0 = snap_slot(sb, 0);
    let s1 = snap_slot(sb, 1);
    let sd = snap_def(sb);

    let status_hdr = if accepted {
        "{\"status\":\"accepted\",\"state\":{"
    } else {
        "{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{"
    };
    var out: u8[>..] = [];
    let part1 = str(
        status_hdr,
        "\"g_s0_media\":", g0.media, ",\"g_s0_comp\":", bstr(g0.comp), ",\"g_s0_pri\":", g0.pri,
        ",\"g_s1_media\":", g1.media, ",\"g_s1_comp\":", bstr(g1.comp), ",\"g_s1_pri\":", g1.pri,
        ",\"g_def_media\":", gd.media, ",\"g_def_comp\":", bstr(gd.comp), ",\"g_def_pri\":", gd.pri
    );
    let part2 = str(
        ",\"c_s0_media\":", c0.media, ",\"c_s0_comp\":", bstr(c0.comp), ",\"c_s0_pri\":", c0.pri,
        ",\"c_s1_media\":", c1.media, ",\"c_s1_comp\":", bstr(c1.comp), ",\"c_s1_pri\":", c1.pri,
        ",\"c_def_media\":", cd.media, ",\"c_def_comp\":", bstr(cd.comp), ",\"c_def_pri\":", cd.pri
    );
    let part3 = str(
        ",\"s_s0_media\":", s0.media, ",\"s_s0_comp\":", bstr(s0.comp), ",\"s_s0_pri\":", s0.pri,
        ",\"s_s1_media\":", s1.media, ",\"s_s1_comp\":", bstr(s1.comp), ",\"s_s1_pri\":", s1.pri,
        ",\"s_def_media\":", sd.media, ",\"s_def_comp\":", bstr(sd.comp), ",\"s_def_pri\":", sd.pri,
        ",\"last_matched\":", bstr(s.last_matched),
        ",\"last_media\":", s.last_media,
        ",\"last_comp\":", bstr(s.last_comp),
        ",\"last_pri\":", s.last_pri,
        "}}",
    );
    append_yaml(out, part1);
    append_yaml(out, part2);
    append_yaml(out, part3);
    return out;
}
