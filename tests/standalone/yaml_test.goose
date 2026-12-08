import cli from "../../cmd/silly-server";
import quill from "../../vendors/quill";
import silly from "../..";

import os;
import std;

import cli.yaml.paths;
import cli.yaml.reader;

extern fn yaml_test_pid() -> i32 = "getpid";

fn value(doc: standalone::YamlDocument&, node: i64, key: const u8[:]) -> i64 {
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let item = doc.edges[edge];
        if standalone::yaml_text(doc, item.key) == key {
            return item.value;
        }
        edge = item.next;
    }
    assert(false);
    return -1;
}

fn text(doc: standalone::YamlDocument&, node: i64, key: const u8[:]) -> const u8[:] {
    return standalone::yaml_text(doc, value(doc, node, key));
}

fn check_documents() {
    var doc = standalone::YamlDocument {
    };
    let input = str("---\r\n# site configuration\r\nstash:\n  primary: &primary\n    port: 80\n    mode: ON\n",
        "  backup: &other {port: 443, file: 'a#b: c', name: \"A\\u0042\"}\n",
        "node:\n  port: 9000\n  <<: [*primary, *other]\n",
        "more: {<<: [*primary, *other], name: 'O''Neil'}\n",
        "chain:\n  - file.dir: public\n  - file.dir: secondary\n...\n");
    assert(standalone::read_yaml(doc, "silly.conf", input));
    let node = value(doc, doc.root, "node");
    assert(text(doc, node, "port") == "9000");
    assert(text(doc, node, "mode") == "ON");
    assert(text(doc, node, "file") == "a#b: c");
    assert(text(doc, node, "name") == "AB");
    let other = value(doc, doc.root, "more");
    assert(text(doc, other, "port") == "80");
    assert(text(doc, other, "name") == "O'Neil");
    let sequence = value(doc, doc.root, "chain");
    let first = doc.edges[doc.nodes[sequence].first];
    let last = doc.edges[first.next];
    assert(text(doc, first.value, "file.dir") == "public");
    assert(text(doc, last.value, "file.dir") == "secondary");
    assert(last.next == -1);
    var full = standalone::YamlDocument {
        steps_max: doc.steps,
        ..
    };
    assert(standalone::read_yaml(full, "same.conf", input));
    var short = standalone::YamlDocument {
        steps_max: doc.steps - 1,
        ..
    };
    assert(!standalone::read_yaml(short, "same.conf", input));
    assert(short.root == -1);
    assert(short.error == "YAML resolution work limit exceeded");
}

fn check_source() {
    let path = str("/tmp/silly-config-source-", yaml_test_pid());
    assert(write_file(path, "set: &local {dir: relative}\nroot: *local\n"));
    let input = str("config: !file ", path, "\nagain: !file ", path, "\nmissing: !env SILLY_YAML_TEST_UNSET_0A16\n");
    var doc = standalone::YamlDocument {
    };
    assert(standalone::read_yaml(doc, "site/main.yml", input));
    let included = value(doc, doc.root, "config");
    assert(included == value(doc, doc.root, "again"));
    let dir = value(doc, value(doc, included, "root"), "dir");
    assert(standalone::yaml_source(doc, dir) == path);
    assert(standalone::yaml_text(doc, dir) == "relative");
    assert(doc.sources.len == 2);
    assert(text(doc, doc.root, "missing") == "");
    assert(write_file(path, "first: value\nsecond: *absent\n"));
    var bad = standalone::YamlDocument {
    };
    assert(!standalone::read_yaml(bad, "site/main.yml", input));
    assert(bad.error_path == path);
    assert(bad.error_line == 2);
    assert(bad.error_parent_path == "site/main.yml");
    assert(bad.error_parent_line == 1);
    assert(write_file(path, str("again: !file ", path, "\n")));
    var cycle = standalone::YamlDocument {
    };
    assert(!standalone::read_yaml(cycle, "site/main.yml", input));
    assert(cycle.error == "cyclic YAML reference");
    assert(delete_file(path));
}

fn check_errors() {
    let invalid = [
        "a: *missing", "a: &a {child: *a}", "a: &n x\nb: &n y",
        "{\"a\": 0, \"\\u0061\": 1}", "a: !unknown tag", "a: !env [PORT]",
        "a: \"unclosed", "a: one\n---\nx: two", "a: {<<: [1, 2]}", "a: |\n  text\n",
        "a:\n\tb: v", "a: [one, two", "[{a: one} garbage]", "key: [one,,two]"
    ];
    for input in invalid {
        var doc = standalone::YamlDocument {
        };
        assert(!standalone::read_yaml(doc, "silly.conf", input));
        assert(doc.root == -1);
        assert(doc.error.len > 0);
        assert(doc.error_path == "silly.conf");
    }
}

fn check_canonical_cache() {
    let directory = str(".silly-yaml-cache-", yaml_test_pid());
    let path = str(directory, "/file.yml");
    assert(make_dir(directory));
    assert(write_file(path, "value"));
    var absolute: u8[..4096] = [];
    assert(standalone::yaml_canonical_path(path, absolute));
    let relative = str(directory, "/../", directory, "/./file.yml");
    let input = str("first: !file ", path, "\nsecond: !file ", relative, "\nthird: !file ", absolute, "\n");
    var doc = standalone::YamlDocument {
    };
    assert(standalone::read_yaml(doc, "site.yml", input));
    assert(doc.sources.len == 2);
    let first = value(doc, doc.root, "first");
    assert(first == value(doc, doc.root, "second"));
    assert(first == value(doc, doc.root, "third"));
    assert(delete_file(path));
    assert(delete_dir(directory));
}

fn check_include_depth() {
    let directory = str("/tmp/silly-yaml-depth-", yaml_test_pid());
    assert(make_dir(directory));
    for i in 33 {
        let path = str(directory, "/", i, ".yml");
        let data: u8[>..] = if i == 32 {
            "value"
        } else {
            str("!file ", directory, "/", i + 1, ".yml")
        };
        assert(write_file(path, data));
    }
    let shallow = str("first: !file ", directory, "/32.yml\nsecond: !file ", directory, "/1.yml\n");
    var accepted = standalone::YamlDocument {
    };
    assert(standalone::read_yaml(accepted, "site.yml", shallow));
    assert(accepted.sources.len == 33);
    let deep = str("first: !file ", directory, "/32.yml\nsecond: !file ", directory, "/0.yml\n");
    var rejected = standalone::YamlDocument {
    };
    assert(!standalone::read_yaml(rejected, "site.yml", deep));
    assert(rejected.root == -1);
    assert(rejected.error == "YAML included document depth exceeded");
    for i in 33 {
        assert(delete_file(str(directory, "/", i, ".yml")));
    }
    assert(delete_dir(directory));
}

fn::main() {
    check_canonical_cache();
    check_include_depth();
    check_documents();
    check_source();
    check_errors();
}
