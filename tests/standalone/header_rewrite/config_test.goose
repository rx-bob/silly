namespace standalone_header_rewrite_test;

import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;
import cli.configuration.header_rewrites;
import cli.configuration.types;
import cli.yaml.nodes;
import cli.yaml.reader;

fn check_header_rewrite_scopes() {
    let input = str("header.add: 'X-Site: public'\nheader.append:\n  - 'X-Trace: first'\n  - 'X-Trace: second'\n",
        "header.unsetunless:\n  header: [X-Keep, x-extra]\n  when: early\nlisten: 8080\n",
        "hosts:\n  one.test:\n    header.set: 'X-Host: one'\n    paths:\n      /:\n        header.merge: 'Vary: Origin'\n        file.dir: public\n",
        "  two.test:\n    paths:\n      /:\n        file.dir: other\n");
    var config = standalone::Config {
    };
    let result = standalone::parse_config("site.conf", input, config);
    assert(result.ok);
    assert(config.global_header_count == 4);
    assert(config.header_rewrites[0].operation == silly::HeaderRewrite.Add);
    assert(config.header_rewrites[0].phase == silly::HeaderRewritePhase.Final);
    let first_name = config.header_names[config.header_rewrites[0].names_start];
    assert(config.header_bytes[first_name.start..first_name.start + first_name.bytes] == "X-Site");
    assert(config.header_bytes[config.header_rewrites[0].value_start..
        config.header_rewrites[0].value_start + config.header_rewrites[0].value_bytes] == "public");
    assert(config.header_rewrites[1].operation == silly::HeaderRewrite.Append);
    assert(config.header_rewrites[2].operation == silly::HeaderRewrite.Append);
    assert(config.header_rewrites[3].operation == silly::HeaderRewrite.UnsetUnless);
    assert(config.header_rewrites[3].phase == silly::HeaderRewritePhase.Early);
    assert(config.header_rewrites[3].names_count == 2);
    assert(config.header_rewrites[3].names_start == 3);
    assert(config.hosts[0].header_count == 1);
    assert(config.paths[0].header_count == 1);
    assert(config.hosts[1].header_count == 0);
    assert(config.paths[1].header_count == 0);
    let merged_name = config.header_names[config.header_rewrites[5].names_start];
    assert(config.header_bytes[merged_name.start..merged_name.start + merged_name.bytes] == "Vary");

    let chain_input = str("listen: 8080\nhosts:\n  one.test:\n    paths:\n",
        "      /chain:\n        - header.add: 'X-Chain: one'\n          file.dir: public\n",
        "        - header.append: 'X-Chain: two'\n          file.dir: other\n",
        "      /sibling:\n        header.set: 'X-Sibling: yes'\n        file.dir: public\n");
    var chain_config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", chain_input, chain_config).ok);
    assert(chain_config.paths.len == 2);
    assert(chain_config.paths[0].header_count == 2);
    assert(chain_config.paths[1].header_count == 1);
    assert(chain_config.header_rewrites[0].operation == silly::HeaderRewrite.Add);
    assert(chain_config.header_rewrites[1].operation == silly::HeaderRewrite.Append);
    assert(chain_config.header_rewrites[2].operation == silly::HeaderRewrite.Set);
}

fn check_header_rewrite_operands() {
    let remaining_input = str("header.setifempty:\n  header: 'X-URL: https://example.test/a:b'\n",
        "  when: all\n",
        "header.unset: [X-Old, x-debug]\nheader.unsetunless: []\nlisten: 8080\n",
        "hosts: {one.test: {paths: {/: {file.dir: public}}}}");
    var remaining_config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", remaining_input, remaining_config).ok);
    assert(remaining_config.header_rewrites.len == 4);
    assert(remaining_config.header_rewrites[0].operation == silly::HeaderRewrite.SetIfEmpty);
    assert(remaining_config.header_rewrites[0].phase == silly::HeaderRewritePhase.All);
    assert(remaining_config.header_rewrites[1].operation == silly::HeaderRewrite.Unset);
    assert(remaining_config.header_rewrites[2].operation == silly::HeaderRewrite.Unset);
    assert(remaining_config.header_rewrites[3].operation == silly::HeaderRewrite.UnsetUnless);
    assert(remaining_config.header_rewrites[3].names_count == 0);
    let url = remaining_config.header_rewrites[0];
    assert(remaining_config.header_bytes[url.value_start..url.value_start + url.value_bytes]
        == "https://example.test/a:b");

    let sequence_map = str("header.add:\n  header:\n    - 'X-One: one'\n    - 'X-Two: two'\n",
        "  when: all\nlisten: 8080\nhosts: {one.test: {paths: {/: {file.dir: public}}}}");
    var sequence_config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", sequence_map, sequence_config).ok);
    assert(sequence_config.header_rewrites.len == 2);
    assert(sequence_config.header_rewrites[0].phase == silly::HeaderRewritePhase.All);
    assert(sequence_config.header_rewrites[1].phase == silly::HeaderRewritePhase.All);

    let extension_filter = str("listen: 8080\nfile.custom-handler: ",
        "{extension: .txt, silly.file: text/plain, header.set: 'X-Unsupported: value'}\n",
        "hosts: {one.test: {paths: {/: {file.dir: public}}}}");
    var extension_config = standalone::Config {
    };
    assert(!standalone::parse_config("site.conf", extension_filter, extension_config).ok);
    assert(extension_config.header_rewrites.len == 0);
}

fn check_header_rewrite_origin() {
    let merged_rule = str("/tmp/silly-header-merge-", time_ns());
    assert(write_file(merged_rule, "header.add: 'X-Merged: yes'\n"));
    let merged_input = str("listen: 8080\nhosts:\n  one.test:\n    paths:\n      /:\n",
        "        <<: !file ", merged_rule, "\n        file.dir: public\n");
    var merged_config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", merged_input, merged_config).ok);
    let merged_mark = merged_config.header_rewrites[0].mark;
    assert(merged_config.sources[merged_mark.source].path == merged_rule);
    assert(merged_mark.line == 1);
    assert(delete_file(merged_rule));
}

fn check_header_rewrite_rejections() {
    var config = standalone::Config {
    };
    let suffix = str("\nlisten: 8080\nhosts: {one.test: {paths: {/: {file.dir: public}}}}\n");
    let duplicate = standalone::parse_config("site.conf",
        str("header.add: 'X-One: 1'\nheader.add: 'X-Two: 2'", suffix), config);
    assert(!duplicate.ok);
    assert(duplicate.line == 2);

    let included_path = str("/tmp/silly-header-source-", time_ns());
    assert(write_file(included_path, "Transfer-Encoding: forbidden\n"));
    let included = standalone::parse_config("site.conf",
        str("header.add: !file ", included_path, "\n", suffix), config);
    assert(!included.ok);
    assert(included.source == included_path);
    assert(included.line == 1);
    assert(delete_file(included_path));

    for operand in[
        "header.add: {value: 'X-Test: yes'}",
        "header.add: {header: 'X-Test: yes', when: later}",
        "header.add: 'Content-Length: 4'",
        "header.unset: [X-Good, Transfer-Encoding]",
        "header.unsetunless: {header: [X-Good, Date]}",
        "header.set: 'bad header: value'",
        "header.set: 12",
    ] {
        var invalid_config = standalone::Config {
        };
        let rejected = standalone::parse_config("site.conf", str(operand, suffix), invalid_config);
        assert(!rejected.ok);
        assert(rejected.line > 0);
        assert(invalid_config.header_rewrites.len == 0);
        assert(invalid_config.header_names.len == 0);
        assert(invalid_config.header_bytes.len == 0);
    }
}

fn check_header_rewrite_name_budget() {
    var doc = standalone::YamlDocument {
    };
    assert(standalone::read_yaml(doc, "site.conf", "header.add: 'X-Budget: value'"));
    var config = standalone::Config {
    };
    for index in standalone::CONFIG_HEADER_REWRITES_MAX {
        config.header_names.push(standalone::HeaderNameConfig {
            });
    }
    var result = standalone::ConfigResult {
    };
    assert(!standalone::read_header_rules(doc, doc.root, config, result));
    assert(config.header_names.len == standalone::CONFIG_HEADER_REWRITES_MAX);
    assert(config.header_rewrites.len == 0);
    assert(config.header_bytes.len == 0);
}

fn::main() {
    standalone_header_rewrite_test::check_header_rewrite_scopes();
    standalone_header_rewrite_test::check_header_rewrite_operands();
    standalone_header_rewrite_test::check_header_rewrite_origin();
    standalone_header_rewrite_test::check_header_rewrite_rejections();
    standalone_header_rewrite_test::check_header_rewrite_name_budget();
}
