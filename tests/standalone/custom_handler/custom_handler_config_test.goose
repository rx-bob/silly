import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.config;
import cli.configuration.types;

fn check_parse_ok(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let result = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(result.ok);
}

fn check_parse_err(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let result = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(!result.ok);
    assert(result.line > 0);
    assert(result.column > 0);
    assert(result.error.len > 0);
}

fn check_valid_forms() {
    check_parse_ok(str(
        "listen: 8080\n",
        "file.custom-handler:\n",
        "  extension: .txt\n",
        "  silly.file: text/plain\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: public\n"));

    check_parse_ok(str(
        "listen: 8080\n",
        "hosts:\n",
        "  localhost:\n",
        "    file.custom-handler:\n",
        "      - extension: [.HTML, .htm]\n",
        "        silly.file: text/html\n",
        "        setenv:\n",
        "          APP_ENV: prod\n",
        "        unsetenv: [DEBUG, TRACE]\n",
        "      - extension: default\n",
        "        silly.file: application/octet-stream\n",
        "        unsetenv: LEGACY\n",
        "    paths:\n",
        "      /:\n",
        "        file.custom-handler:\n",
        "          extension: .json\n",
        "          silly.file: application/json\n",
        "          stash: on\n",
        "        file.dir: public\n"));
}

fn check_rejected_directives() {
    let base = str(
        "listen: 8080\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: public\n",
        "        file.custom-handler:\n",
        "          extension: .php\n",
        "          silly.file: text/plain\n");
    check_parse_err(str(base, "          fastcgi.connect: 127.0.0.1:9000\n"));
    check_parse_err(str(base, "          fastcgi.spawn: /usr/bin/php-cgi\n"));
    check_parse_err(str(base, "          mruby.handler: \"proc {}\"\n"));
    check_parse_err(str(base, "          proxy.reverse.url: http://127.0.0.1:8080\n"));
    check_parse_err(str(base, "          redirect: /other\n"));
    check_parse_err(str(base, "          header.set: \"X-Test: 1\"\n"));
    check_parse_err(str(base, "          file.mime.addtypes:\n            text/plain: .log\n"));
    check_parse_err(str(base, "          file.dir: other\n"));
    check_parse_err(str(base, "          file.index: [index.html]\n"));
    check_parse_err(str(base, "          file.dirlisting: ON\n"));
    check_parse_err(str(base, "          file.send-compressed: ON\n"));
    check_parse_err(str(base,
        "          file.custom-handler:\n            extension: .css\n            silly.file: text/css\n"));
}

fn check_malformed_blocks() {
    let host_head = str(
        "listen: 8080\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: public\n");

    check_parse_err(str(host_head, "        file.custom-handler: []\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: []\n          silly.file: text/plain\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: [.txt, .TXT]\n          silly.file: text/plain\n"));
    check_parse_err(str(host_head, "        file.custom-handler:\n          silly.file: text/plain\n"));
    check_parse_err(str(host_head, "        file.custom-handler:\n          extension: .txt\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: .txt\n          silly.file: invalid\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: .txt\n",
        "          silly.file: text/plain\n          setenv:\n            \"BAD=NAME\": val\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: .txt\n",
        "          silly.file: text/plain\n          unsetenv: \"BAD=NAME\"\n"));
}

fn compiled_ext_map(cfg: standalone::Config&, action_idx: i64) -> silly::CompiledExtensionMap {
    let span = cfg.ext_maps[cfg.actions[action_idx].ext_map_id];
    return silly::CompiledExtensionMap {
        entries: cfg.ext_entries[span.entry_start..span.entry_start + span.entry_count],
        env_rules: cfg.ext_env_rules[span.env_rule_start..span.env_rule_start + span.env_rule_count],
        env_bytes: cfg.ext_env_bytes[span.env_byte_start..span.env_byte_start + span.env_byte_count],
        has_dynamic: span.has_dynamic,
        default_index: span.default_index,
    };
}

fn check_inheritance_and_mime_composition() {
    let yaml = str(
        "listen: 8080\n",
        "file.custom-handler:\n",
        "  - extension: [.a, default]\n    silly.file: text/global\n",
        "  - extension: .a\n    silly.file: text/global-seq\n",
        "hosts:\n",
        "  h1:\n",
        "    file.custom-handler:\n      extension: .b\n      silly.file: text/host\n",
        "    paths:\n",
        "      /p1:\n        file.dir: p1\n",
        "      /p2:\n        file.dir: p2\n",
        "        file.mime.removetypes: [.b]\n",
        "      /p3:\n        file.dir: p3\n",
        "        file.mime.settypes: {}\n",
        "      /p4:\n        file.dir: p4\n",
        "        file.mime.addtypes:\n          text/static: .a\n",
        "        file.custom-handler:\n          extension: .a\n          silly.file: text/custom\n",
        "  h2:\n",
        "    paths:\n",
        "      /:\n        file.dir: h2\n",
    );
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("test.yaml", yaml, cfg);
    assert(res.ok);
    assert(cfg.actions.len == 5);
    assert(cfg.actions[0].ext_map_id >= 0);
    assert(cfg.actions[4].ext_map_id >= 0);
    assert(cfg.actions[0].ext_map_id != cfg.actions[4].ext_map_id);

    let m_p1 = compiled_ext_map(cfg, 0);
    let r_a = silly::extension_lookup_path(m_p1, "x.a");
    assert(r_a.found);
    assert(m_p1.entries[r_a.entry_index].media == "text/global-seq");
    let r_b = silly::extension_lookup_path(m_p1, "x.b");
    assert(r_b.found);
    assert(m_p1.entries[r_b.entry_index].media == "text/host");

    let m_p2 = compiled_ext_map(cfg, 1);
    let r_p2_b = silly::extension_lookup_path(m_p2, "x.b");
    assert(r_p2_b.found);
    assert(r_p2_b.is_default);

    let m_p3 = compiled_ext_map(cfg, 2);
    let r_p3_a = silly::extension_lookup_path(m_p3, "x.a");
    assert(r_p3_a.found);
    assert(r_p3_a.is_default);

    let m_p4 = compiled_ext_map(cfg, 3);
    let r_p4_a = silly::extension_lookup_path(m_p4, "x.a");
    assert(r_p4_a.found);
    assert(m_p4.entries[r_p4_a.entry_index].media == "text/custom");

    let m_h2 = compiled_ext_map(cfg, 4);
    let r_h2_b = silly::extension_lookup_path(m_h2, "x.b");
    assert(r_h2_b.found);
    assert(r_h2_b.is_default);
}

fn check_dedup_and_failed_cleanup() {
    let dup_yaml = str(
        "listen: 8080\n",
        "file.custom-handler:\n  extension: .txt\n  silly.file: text/plain\n",
        "hosts:\n  localhost:\n    paths:\n",
        "      /a:\n        file.dir: a\n",
        "      /b:\n        file.dir: b\n",
    );
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("test.yaml", dup_yaml, cfg);
    assert(res.ok);
    assert(cfg.ext_maps.len == 1);
    assert(cfg.actions[0].ext_map_id == 0);
    assert(cfg.actions[1].ext_map_id == 0);

    let bad_yaml = str(
        "listen: 8080\n",
        "file.custom-handler:\n  extension: .txt\n  silly.file: text/plain\n",
        "hosts:\n  localhost:\n    paths:\n      /a:\n        file.dir: a\n      /bad:\n        unknown: 1\n",
    );
    let bad_res = standalone::parse_config("test.yaml", bad_yaml, cfg);
    assert(!bad_res.ok);
    assert(cfg.ext_maps.len == 0);
    assert(cfg.ext_entries.len == 0);
    assert(cfg.ext_env_rules.len == 0);
    assert(cfg.ext_env_bytes.len == 0);
}

fn check_mime_addtypes_clears_inherited_and_env_compile() {
    let yaml = str(
        "listen: 8080\n",
        "file.custom-handler:\n",
        "  extension: [.a, .b]\n",
        "  silly.file: text/global\n",
        "  setenv:\n    APP_ENV: prod\n",
        "  unsetenv: [OLD_VAR]\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /cleared:\n",
        "        file.dir: p1\n",
        "        file.mime.addtypes:\n",
        "          text/static: .a\n",
    );
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("test.yaml", yaml, cfg);
    assert(res.ok);
    let m = compiled_ext_map(cfg, 0);
    assert(!silly::extension_lookup_path(m, "x.a").found);
    let rb = silly::extension_lookup_path(m, "x.b");
    assert(rb.found);
    assert(rb.env_count == 2);
    assert(cfg.ext_env_rules.len > 0);
    assert(cfg.ext_env_bytes.len > 0);
}

fn check_dotless_mime_clears_inherited_custom_handler() {
    let yaml = str(
        "listen: 8080\n",
        "file.custom-handler:\n",
        "  extension: [.txt, .log]\n",
        "  silly.file: text/global\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /add:\n",
        "        file.dir: p1\n",
        "        file.mime.addtypes:\n",
        "          text/static: txt\n",
        "      /rem:\n",
        "        file.dir: p2\n",
        "        file.mime.removetypes: [txt]\n",
    );
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("test.yaml", yaml, cfg);
    assert(res.ok);
    let m_add = compiled_ext_map(cfg, 0);
    assert(!silly::extension_lookup_path(m_add, "x.txt").found);
    assert(silly::extension_lookup_path(m_add, "x.log").found);
    let m_rem = compiled_ext_map(cfg, 1);
    assert(!silly::extension_lookup_path(m_rem, "x.txt").found);
    assert(silly::extension_lookup_path(m_rem, "x.log").found);
}

fn check_budget_exhaustion() {
    var yaml = str("listen: 8080\nhosts:\n  localhost:\n    paths:\n");
    for i in 130 {
        yaml.append(str("      /p", i, ":\n        file.dir: d\n"));
        yaml.append(str(
            "        file.custom-handler:\n          extension: .e",
            i,
            "\n          silly.file: text/plain\n",
            ));
    }
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("test.yaml", yaml, cfg);
    assert(!res.ok);
    assert(cfg.ext_maps.len == 0);
    assert(cfg.ext_entries.len == 0);
}

fn main() {
    check_valid_forms();
    check_rejected_directives();
    check_malformed_blocks();
    check_inheritance_and_mime_composition();
    check_dedup_and_failed_cleanup();
    check_mime_addtypes_clears_inherited_and_env_compile();
    check_dotless_mime_clears_inherited_custom_handler();
    check_budget_exhaustion();
}
