import cli from "../../../cmd/silly-server";
import silly from "../../..";

import cli.config;
import cli.configuration.types;

fn check_mime_directives() {
    let yaml = "listen: 8080\nfile.mime.addtypes:\n  text/plain: txt\n  application/wasm:\n    extensions: [wasm]\n    is_compressible: YES\n    priority: highest\n  text/csv: [csv, tsv]\nfile.mime.removetypes: [gif]\nfile.mime.setdefaulttype: application/x-fallback\nhosts:\n  a:\n    paths:\n      /:\n        file.dir: public\n      /sub:\n        file.dir: public\n        file.mime.addtypes:\n          text/x-sub: sub\n  b:\n    file.mime.settypes: {}\n    paths:\n      /:\n        file.dir: public\n      /dup:\n        file.dir: public\n";
    var cfg = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", yaml, cfg).ok);
    assert(cfg.actions.len == 4);
    let a_root = cfg.actions[0].mime_map_id;
    let a_sub = cfg.actions[1].mime_map_id;
    let b_root = cfg.actions[2].mime_map_id;
    let b_dup = cfg.actions[3].mime_map_id;
    assert(a_root >= 0);
    assert(a_sub >= 0);
    assert(a_sub != a_root);
    assert(b_root >= 0);
    assert(b_root != a_root);
    assert(b_dup == b_root);

    let span_a = cfg.mime_maps[a_root];
    let map_a = silly::CompiledMimeMap {
        entries: cfg.mime_entries[span_a.entry_start..span_a.entry_start + span_a.entry_count],
        default_type: span_a.default_type[..],
        default_attributes: span_a.default_attributes,
    };
    assert(silly::mime_lookup_path(map_a, "/a.wasm").media_type == "application/wasm");
    assert(silly::mime_lookup_path(map_a, "/a.wasm").attributes.is_compressible);
    assert(silly::mime_lookup_path(map_a, "/a.wasm").attributes.priority == silly::MimePriority.Highest);
    assert(silly::mime_lookup_path(map_a, "/a.tsv").media_type == "text/csv");
    assert(silly::mime_lookup_path(map_a, "/a.gif").media_type == "application/x-fallback");

    let span_sub = cfg.mime_maps[a_sub];
    let map_sub = silly::CompiledMimeMap {
        entries: cfg.mime_entries[span_sub.entry_start..span_sub.entry_start + span_sub.entry_count],
        default_type: span_sub.default_type[..],
        default_attributes: span_sub.default_attributes,
    };
    assert(silly::mime_lookup_path(map_sub, "/a.sub").media_type == "text/x-sub");
    assert(silly::mime_lookup_path(map_a, "/a.sub").media_type == "application/x-fallback");

    let span_b = cfg.mime_maps[b_root];
    assert(span_b.entry_count == 0);
    assert(span_b.default_type[..] == "application/x-fallback");

    var bad_cfg = standalone::Config {
    };
    let bad_custom = "listen: 8080\nhosts:\n  a:\n    paths:\n      /:\n        file.custom-handler:\n          extension: .php\n          file.mime.addtypes: {text/plain: txt}\n          proxy.reverse.url: http://127.0.0.1:9000\n";
    assert(!standalone::parse_config("site.conf", bad_custom, bad_cfg).ok);
}
