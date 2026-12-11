namespace standalone;

import silly from "../../..";

import std;

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn clear_header_rewrites(config: Config&) {
    config.header_rewrites.clear();
    config.proxy_header_rewrites.clear();
    config.header_names.clear();
    config.header_bytes.clear();
    config.global_header_start = 0;
    config.global_header_count = 0;
    config.global_proxy_header_start = 0;
    config.global_proxy_header_count = 0;
}

fn end_path_header_scope(path: PathConfig&, config: Config&) {
    path.header_count = config.header_rewrites.len - path.header_start;
    path.proxy_header_count = config.proxy_header_rewrites.len - path.proxy_header_start;
}

fn end_host_header_scope(host: HostConfig&, config: Config&) {
    host.header_count = config.header_rewrites.len - host.header_start;
    host.proxy_header_count = config.proxy_header_rewrites.len - host.proxy_header_start;
}

fn end_global_header_scope(config: Config&) {
    config.global_header_count = config.header_rewrites.len;
    config.global_proxy_header_count = config.proxy_header_rewrites.len;
}

fn header_policy_for(name: const u8[:]) -> silly::HeaderRewritePolicy {
    if starts_with(name, "proxy.") {
        return silly::HeaderRewritePolicy.UpstreamRequest;
    }
    return silly::HeaderRewritePolicy.Response;
}

fn header_operation(name: const u8[:]) -> silly::HeaderRewrite {
    let op_name = if starts_with(name, "proxy.") {
        name[6..]
    } else {
        name
    };
    if op_name == "header.add" {
        return silly::HeaderRewrite.Add;
    }
    if op_name == "header.append" {
        return silly::HeaderRewrite.Append;
    }
    if op_name == "header.merge" {
        return silly::HeaderRewrite.Merge;
    }
    if op_name == "header.set" {
        return silly::HeaderRewrite.Set;
    }
    if op_name == "header.setifempty" {
        return silly::HeaderRewrite.SetIfEmpty;
    }
    if op_name == "header.unset" {
        return silly::HeaderRewrite.Unset;
    }
    if op_name == "header.cookie.unset" {
        return silly::HeaderRewrite.CookieUnset;
    }
    if op_name == "header.cookie.unsetunless" {
        return silly::HeaderRewrite.CookieUnsetUnless;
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

fn header_rewrites_count(config: Config&, policy: silly::HeaderRewritePolicy) -> i64 {
    return if policy == silly::HeaderRewritePolicy.UpstreamRequest {
        config.proxy_header_rewrites.len
    } else {
        config.header_rewrites.len
    };
}

fn push_header_rewrite_config(config: Config&, policy: silly::HeaderRewritePolicy, entry: HeaderRewriteConfig) {
    if policy == silly::HeaderRewritePolicy.UpstreamRequest {
        config.proxy_header_rewrites.push(entry);
    } else {
        config.header_rewrites.push(entry);
    }
}

fn append_header_name(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&,
    policy: silly::HeaderRewritePolicy, allow_protected: bool) -> bool {
        if !is_string(doc, id) {
            return compile_error(result, doc, id, "header name must be a string");
        }
        let name = yaml_text(doc, id);
        let valid = if allow_protected {
            silly::valid_header_name(name)
        } else {
            silly::header_rewrite_name_valid(name, policy)
        };
        if !valid {
            return compile_error(result, doc, id, "invalid or protected header name");
        }
        if config.header_names.len >= CONFIG_HEADER_REWRITES_MAX || name.len > CONFIG_HEADER_REWRITE_BYTES_MAX
            || config.header_bytes.len > CONFIG_HEADER_REWRITE_BYTES_MAX - name.len {
                return compile_error(result, doc, id, "header rewrite configuration budget exceeded");
        }
        let start = config.header_bytes.len;
        config.header_bytes.append(name);
        config.header_names.push(HeaderNameConfig {
            start: start,
            bytes: name.len
        });
        return true;
    }

struct HeaderDirectiveSpec {
    operation: silly::HeaderRewrite,
    phase: silly::HeaderRewritePhase,
    policy: silly::HeaderRewritePolicy = silly::HeaderRewritePolicy.Response,
}

fn append_header_value(doc: YamlDocument&, id: i64, spec: HeaderDirectiveSpec, config: Config&,
    result: ConfigResult&) -> bool {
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
        if !silly::header_rewrite_name_valid(name, spec.policy) {
            return compile_error(result, doc, id, "invalid or protected header name");
        }
        let value = silly::trim_http_space(operand[name_end + 1..]);
        if !silly::valid_header_value(value) {
            return compile_error(result, doc, id, "invalid header value");
        }
        if config.header_names.len >= CONFIG_HEADER_REWRITES_MAX
            || header_rewrites_count(config, spec.policy) >= CONFIG_HEADER_REWRITES_MAX
            || name.len + value.len > CONFIG_HEADER_REWRITE_BYTES_MAX
            || config.header_bytes.len > CONFIG_HEADER_REWRITE_BYTES_MAX - name.len - value.len {
                return compile_error(result, doc, id, "header rewrite configuration budget exceeded");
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
        push_header_rewrite_config(config, spec.policy, HeaderRewriteConfig {
            operation: spec.operation,
            phase: spec.phase,
            names_start: name_index,
            names_count: 1,
            value_start: stored_value_start,
            value_bytes: value.len,
            mark: config_mark(doc, id),
        });
        return true;
    }

fn append_header_name_operation(doc: YamlDocument&, id: i64, spec: HeaderDirectiveSpec, config: Config&,
    result: ConfigResult&) -> bool {
        let names_start = config.header_names.len;
        let allow_protected = spec.operation == silly::HeaderRewrite.CookieUnset
            || spec.operation == silly::HeaderRewrite.CookieUnsetUnless;
        if is_sequence(doc, id) {
            var edge = doc.nodes[id].first;
            for step in doc.edges.len {
                if edge < 0 {
                    break;
                }
                if !append_header_name(doc, doc.edges[edge].value, config, result, spec.policy, allow_protected) {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
            assert(edge < 0);
        } else if !append_header_name(doc, id, config, result, spec.policy, allow_protected) {
            return false;
        }
        let count = config.header_names.len - names_start;
        if spec.operation == silly::HeaderRewrite.UnsetUnless
            || spec.operation == silly::HeaderRewrite.CookieUnsetUnless {
                if count == 0 && !is_sequence(doc, id) {
                    return compile_error(result, doc, id, "unsetunless requires a name or sequence of names");
                }
                if header_rewrites_count(config, spec.policy) >= CONFIG_HEADER_REWRITES_MAX {
                    return compile_error(result, doc, id, "header rewrite configuration budget exceeded");
                }
                push_header_rewrite_config(config, spec.policy, HeaderRewriteConfig {
                    operation: spec.operation,
                    phase: spec.phase,
                    names_start: names_start,
                    names_count: count,
                    mark: config_mark(doc, id),
                });
        } else {
            for index in count {
                if header_rewrites_count(config, spec.policy) >= CONFIG_HEADER_REWRITES_MAX {
                    return compile_error(result, doc, id, "header rewrite configuration budget exceeded");
                }
                push_header_rewrite_config(config, spec.policy, HeaderRewriteConfig {
                    operation: spec.operation,
                    phase: spec.phase,
                    names_start: names_start + index,
                    names_count: 1,
                    mark: config_mark(doc, id),
                });
            }
        }
        return true;
    }

fn read_header_directive(doc: YamlDocument&, key: i64, id: i64, config: Config&, result: ConfigResult&) -> bool {
    let directive = yaml_text(doc, key);
    let policy = header_policy_for(directive);
    let operation = header_operation(directive);
    var phase = silly::HeaderRewritePhase.Final;
    var operands = id;
    if is_mapping(doc, id) {
        if policy == silly::HeaderRewritePolicy.UpstreamRequest {
            return compile_error(result, doc, id, "proxy.header directives accept scalar or sequence values");
        }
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
    let spec = HeaderDirectiveSpec {
        operation: operation,
        phase: phase,
        policy: policy,
    };
    if operation == silly::HeaderRewrite.Unset || operation == silly::HeaderRewrite.UnsetUnless
        || operation == silly::HeaderRewrite.CookieUnset
        || operation == silly::HeaderRewrite.CookieUnsetUnless {
            return append_header_name_operation(doc, operands, spec, config, result);
    }
    if is_sequence(doc, operands) {
        var edge = doc.nodes[operands].first;
        for step in doc.edges.len {
            if edge < 0 {
                break;
            }
            if !append_header_value(doc, doc.edges[edge].value, spec, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        assert(edge < 0);
        return true;
    }
    return append_header_value(doc, operands, spec, config, result);
}

fn read_header_rules(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    var edge = doc.nodes[id].first;
    for step in doc.edges.len {
        if edge < 0 {
            break;
        }
        let key = doc.edges[edge].key;
        let name = yaml_text(doc, key);
        if (starts_with(name, "header.") || starts_with(name, "proxy.header."))
            && !read_header_directive(doc, key, doc.edges[edge].value, config, result) {
                return false;
        }
        edge = doc.edges[edge].next;
    }
    assert(edge < 0);
    return true;
}
