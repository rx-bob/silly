namespace standalone;

import silly from "../../../..";

import config;
import configuration.types;
import yaml.reader;

fn clear_resolver_config(config: Config&) {
    config.name_resolution_threads = silly::RESOLVER_THREADS_DEFAULT;
    config.name_resolution_threads_mark = ConfigMark {
    };
}

fn parse_resolver_threads_scalar(doc: YamlDocument&, node: i64) -> i64 {
    if node < 0 || doc.nodes[node].kind != YamlKind.Scalar {
        return -1;
    }
    if doc.sources[doc.nodes[node].source].json_flow && doc.nodes[node].quoted {
        return -1;
    }
    let text = yaml_text(doc, node);
    if text.len == 0 || text.len > 10 {
        return -1;
    }
    var val: i64 = 0;
    for i in text.len {
        let c = text[i];
        if c < '0' || c > '9' {
            return -1;
        }
        val = val * 10 + (c - '0');
        if val > silly::RESOLVER_THREADS_MAX {
            return -1;
        }
    }
    if val < 1 || val > silly::RESOLVER_THREADS_MAX {
        return -1;
    }
    return val;
}

fn read_resolver_config(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let node = member(doc, doc.root, "num-name-resolution-threads");
    if node < 0 {
        return true;
    }
    let count = parse_resolver_threads_scalar(doc, node);
    if count < 1 {
        return compile_error(result, doc, node,
            "num-name-resolution-threads requires an integer between 1 and 64");
    }
    config.name_resolution_threads = count;
    config.name_resolution_threads_mark = config_mark(doc, node);
    return true;
}
