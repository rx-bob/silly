namespace layered_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

import cli.config;
import cli.yaml.reader;

struct Case {
    name: const u8[:],
    first: i64 = 1,
    later: i64 = 2,
    explicit: i64 = 0,
    host: i64 = 0,
    path: i64 = 0,
    before: bool = false,
    include: bool = false,
    invalid: bool = false,
    short: bool = false,
}
struct Outcome {
    published: bool = false,
    winner: i64 = 0,
    media: i64 = 0,
    sibling: i64 = 0,
}
const ROOTS = ["", "/first", "/later", "/explicit"];
const MEDIA = ["", "text/plain", "application/json", "text/csv"];

fn directive(id: i64) -> u8[>..] {
    return str("file.custom-handler: {extension: .note, silly.file: ", MEDIA[id], "}");
}

fn fixture(spec: Case, include: u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let left = if spec.first == 0 {
        "{}"
    } else {
        "{file.dir: /first}"
    };
    format(out, "listen: 8080\nstash:\n  a: &a ", left, "\n  b: &b {file.dir: /later}\n",
        "hosts:\n  one.test:\n    paths:\n      /:\n        - ");
    if spec.before && spec.explicit > 0 {
        format(out, "file.dir: /explicit\n          ");
    }
    if spec.include {
        format(out, "<<: !file ", include, "\n");
    } else {
        format(out, "<<: [*a, *b]\n");
    }
    if !spec.before && spec.explicit > 0 {
        format(out, "          file.dir: /explicit\n");
    }
    if spec.path > 0 {
        format(out, "          ", directive(spec.path), "\n");
    }
    format(out, "        - file.dir: /tail\n");
    if spec.host > 0 {
        format(out, "    ", directive(spec.host), "\n");
    }
    format(out, "    file.dirlisting: ON\n  two.test:\n    paths:\n      /: {file.dir: /other}\n");
    if spec.invalid {
        format(out, "    file.dir: /wrong-scope\n");
    }
    format(out, directive(1), "\nfile.dirlisting: OFF\n");
    return out;
}

fn media_id(config: standalone::Config&, action: standalone::ActionConfig) -> i64 {
    assert(action.extension_count == 1);
    let ext = config.extensions[action.extension_start];
    assert(ext.suffix == ".note");
    for i in MEDIA.len {
        if MEDIA[i] == ext.media {
            return i;
        }
    }
    assert(false);
    return 0;
}

fn observe(config: standalone::Config&, ok: bool) -> Outcome {
    if !ok {
        assert(config.actions.len == 0);
        assert(config.paths.len == 0);
        assert(config.hosts.len == 0);
        return Outcome {
        };
    }
    assert(config.hosts.len == 2);
    let path = config.paths[config.hosts[0].path_start];
    let other = config.paths[config.hosts[1].path_start];
    assert(path.action_count == 2);
    let first = config.actions[path.action_start];
    assert(config.actions[path.action_start + 1].root_path == "/tail");
    let sibling = config.actions[other.action_start];
    assert(first.directory_policy == silly::DirectoryPolicy.List);
    assert(sibling.directory_policy == silly::DirectoryPolicy.Reject);
    for id in ROOTS.len {
        if first.root_path == ROOTS[id] {
            return Outcome {
                published: true,
                winner: id,
                media: media_id(config, first),
                sibling: media_id(config, sibling)
            };
        }
    }
    assert(false);
    return Outcome {
    };
}

fn row(data: u8[>..]&, label: u8[:], action: u8[:], budget: i64, outcome: Outcome) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"budget\":", budget,
        ",\"published\":", outcome.published, ",\"winner\":", outcome.winner, ",\"media\":", outcome.media,
        ",\"sibling\":", outcome.sibling, "}}\n");
}

fn trace_case(data: u8[>..]&, spec: Case, include: u8[:]) {
    let source = fixture(spec, include);
    var complete = standalone::YamlDocument {
    };
    assert(standalone::read_yaml(complete, "site.yml", source));
    let needed = complete.steps;
    let budget = if spec.short {
        needed - 1
    } else {
        needed
    };
    var doc = standalone::YamlDocument {
        steps_max: budget,
        ..
    };
    var config = standalone::Config {
    };
    row(data, "init", str("[", budget, "]"), budget, observe(config, false));
    var ok = standalone::read_yaml(doc, "site.yml", source);
    if ok {
        let result = standalone::compile_config(doc, config);
        ok = result.ok;
    } else {
        assert(doc.error == "YAML resolution work limit exceeded");
        assert(doc.root < 0);
    }
    let outcome = observe(config, ok);
    if !spec.short {
        var public = standalone::Config {
        };
        let result = standalone::parse_config("site.yml", source, public);
        let actual = observe(public, result.ok);
        assert(actual.published == outcome.published);
        assert(actual.winner == outcome.winner);
        assert(actual.media == outcome.media);
        assert(actual.sibling == outcome.sibling);
    }
    let args = str("{\"name\":\"evaluate\",\"args\":[", spec.first, ",", spec.later, ",", spec.explicit, ",1,",
        spec.host, ",", spec.path, ",", needed, ",", !spec.invalid, "]}");
    row(data, spec.name, args, budget, outcome);
}
