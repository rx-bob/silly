namespace standalone;

import silly from "../../..";

import std;

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn header_operation(name: const u8[:]) -> silly::HeaderRewrite {
    if name == "header.add" {
        return silly::HeaderRewrite.Add;
    }
    if name == "header.append" {
        return silly::HeaderRewrite.Append;
    }
    if name == "header.merge" {
        return silly::HeaderRewrite.Merge;
    }
    if name == "header.set" {
        return silly::HeaderRewrite.Set;
    }
    if name == "header.setifempty" {
        return silly::HeaderRewrite.SetIfEmpty;
    }
    if name == "header.unset" {
        return silly::HeaderRewrite.Unset;
    }
    return silly::HeaderRewrite.UnsetUnless;
}

fn header_phase(doc: YamlDocument&, id: i64, phase: silly::HeaderRewritePhase&, result: ConfigResult&) -> bool {
    if !is_string(doc, id) {
        return compile_error(result, doc, id, "header when requires final, early or all");
    }
    let value = yaml_text(doc, id);
    if silly::header_name_equal(value, "FINAL") {
        phase = silly::HeaderRewritePhase.Final;
    } else if silly::header_name_equal(value, "EARLY") {
        phase = silly::HeaderRewritePhase.Early;
    } else if silly::header_name_equal(value, "ALL") {
        phase = silly::HeaderRewritePhase.All;
    } else {
        return compile_error(result, doc, id, "header when requires final, early or all");
    }
    return true;
}

fn append_header_name(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    if !is_string(doc, id) {
        return compile_error(result, doc, id, "header name must be a string");
    }
    let name = yaml_text(doc, id);
    if !silly::header_rewrite_name_valid(name) {
        return compile_error(result, doc, id, "invalid or protected response header name");
    }
    if config.header_names.len >= CONFIG_HEADER_REWRITES_MAX || name.len > CONFIG_HEADER_REWRITE_BYTES_MAX
        || config.header_bytes.len > CONFIG_HEADER_REWRITE_BYTES_MAX - name.len {
        return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
    }
    let start = config.header_bytes.len;
    config.header_bytes.append(name);
    config.header_names.push(HeaderNameConfig {
            start: start,
            bytes: name.len
        });
    return true;
}

fn append_header_value(doc: YamlDocument&, id: i64, operation: silly::HeaderRewrite,
    phase: silly::HeaderRewritePhase, config: Config&, result: ConfigResult&) -> bool {
    if !is_string(doc, id) {
        return compile_error(result, doc, id, "header directive operands must be strings");
    }
    let operand = yaml_text(doc, id);
    var name_end: i64 = -1;
    for index in operand.len {
        if operand[index] == ':' {
            name_end = index;
            break;
        }
    }
    if name_end <= 0 {
        return compile_error(result, doc, id, "header directive requires Name: value");
    }
    let name = operand[..name_end];
    if !silly::header_rewrite_name_valid(name) {
        return compile_error(result, doc, id, "invalid or protected response header name");
    }
    let value = silly::trim_http_space(operand[name_end + 1..]);
    if !silly::valid_header_value(value) {
        return compile_error(result, doc, id, "invalid response header value");
    }
    if config.header_names.len >= CONFIG_HEADER_REWRITES_MAX
        || config.header_rewrites.len >= CONFIG_HEADER_REWRITES_MAX
        || name.len + value.len > CONFIG_HEADER_REWRITE_BYTES_MAX
        || config.header_bytes.len > CONFIG_HEADER_REWRITE_BYTES_MAX - name.len - value.len {
        return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
    }
    let name_start = config.header_bytes.len;
    config.header_bytes.append(name);
    let name_index = config.header_names.len;
    config.header_names.push(HeaderNameConfig {
            start: name_start,
            bytes: name.len
        });
    let stored_value_start = config.header_bytes.len;
    config.header_bytes.append(value);
    config.header_rewrites.push(HeaderRewriteConfig {
            operation: operation,
            phase: phase,
            names_start: name_index,
            names_count: 1,
            value_start: stored_value_start,
            value_bytes: value.len,
            mark: config_mark(doc, id),
        });
    return true;
}

fn append_header_name_operation(doc: YamlDocument&, id: i64, operation: silly::HeaderRewrite,
    phase: silly::HeaderRewritePhase, config: Config&, result: ConfigResult&) -> bool {
    let names_start = config.header_names.len;
    if is_sequence(doc, id) {
        var edge = doc.nodes[id].first;
        for step in doc.edges.len {
            if edge < 0 {
                break;
            }
            let item = doc.edges[edge].value;
            if !append_header_name(doc, item, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        assert(edge < 0);
    } else if !append_header_name(doc, id, config, result) {
        return false;
    }
    let count = config.header_names.len - names_start;
    if operation == silly::HeaderRewrite.UnsetUnless {
        if count == 0 && !is_sequence(doc, id) {
            return compile_error(result, doc, id, "header.unsetunless requires a name or sequence of names");
        }
        if config.header_rewrites.len >= CONFIG_HEADER_REWRITES_MAX {
            return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
        }
        config.header_rewrites.push(HeaderRewriteConfig {
                operation: operation,
                phase: phase,
                names_start: names_start,
                names_count: count,
                mark: config_mark(doc, id),
            });
    } else {
        for index in count {
            if config.header_rewrites.len >= CONFIG_HEADER_REWRITES_MAX {
                return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
            }
            config.header_rewrites.push(HeaderRewriteConfig {
                    operation: operation,
                    phase: phase,
                    names_start: names_start + index,
                    names_count: 1,
                    mark: config_mark(doc, id),
                });
        }
    }
    return true;
}

fn read_header_directive(doc: YamlDocument&, key: i64, id: i64, config: Config&, result: ConfigResult&) -> bool {
    let operation = header_operation(yaml_text(doc, key));
    var phase = silly::HeaderRewritePhase.Final;
    var operands = id;
    if is_mapping(doc, id) {
        if !allowed_members(doc, id, ["header", "when"]) {
            return compile_error(result, doc, id, "header mapping accepts only header and when");
        }
        operands = member(doc, id, "header");
        if operands < 0 {
            return compile_error(result, doc, id, "header mapping requires header");
        }
        let when = member(doc, id, "when");
        if when >= 0 && !header_phase(doc, when, phase, result) {
            return false;
        }
    }
    if operation == silly::HeaderRewrite.Unset || operation == silly::HeaderRewrite.UnsetUnless {
        return append_header_name_operation(doc, operands, operation, phase, config, result);
    }
    if is_sequence(doc, operands) {
        var edge = doc.nodes[operands].first;
        for step in doc.edges.len {
            if edge < 0 {
                break;
            }
            if !append_header_value(doc, doc.edges[edge].value, operation, phase, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        assert(edge < 0);
        return true;
    }
    return append_header_value(doc, operands, operation, phase, config, result);
}

fn read_header_rules(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    var edge = doc.nodes[id].first;
    for step in doc.edges.len {
        if edge < 0 {
            break;
        }
        let key = doc.edges[edge].key;
        let name = yaml_text(doc, key);
        if starts_with(name, "header.") && !read_header_directive(doc, key, doc.edges[edge].value, config, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    assert(edge < 0);
    return true;
}
