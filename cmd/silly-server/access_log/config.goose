namespace standalone;

import silly from "../../..";

import std;

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn clear_access_logs(config: Config&) {
    config.access_logs.clear();
    config.access_log_bytes.clear();
    config.global_access_log_start = 0;
    config.global_access_log_count = 0;
}

fn end_path_access_log_scope(path: PathConfig&, config: Config&) {
    path.access_log_count = config.access_logs.len - path.access_log_start;
}

fn end_host_access_log_scope(host: HostConfig&, config: Config&) {
    host.access_log_count = config.access_logs.len - host.access_log_start;
}

fn append_access_log_bytes(config: Config&, text: const u8[:], start: i64&, bytes: i64&) {
    start = config.access_log_bytes.len;
    bytes = text.len;
    for byte in text {
        config.access_log_bytes.push(byte);
    }
}

fn access_log_valid_path(path: const u8[:]) -> bool {
    if path.len == 0 || path.len >= 1024 {
        return false;
    }
    for byte in path {
        if byte == 0 {
            return false;
        }
    }
    return path != "|";
}

fn access_log_node_mark(doc: YamlDocument&, id: i64) -> ConfigMark {
    return ConfigMark {
        source: doc.nodes[id].source,
        line: doc.nodes[id].line,
    };
}

fn access_log_fail_mark(result: ConfigResult&, mark: ConfigMark, message: const u8[:]) -> bool {
    result.ok = false;
    result.line = mark.line;
    result.error = message;
    return false;
}

fn access_log_fail_node(doc: YamlDocument&, id: i64, result: ConfigResult&,
    message: const u8[:]) -> bool {
        return access_log_fail_mark(result, access_log_node_mark(doc, id), message);
    }

fn access_log_compile_check(format: const u8[:], escape: silly::AccessLogEscape,
    mark: ConfigMark, result: ConfigResult&) -> bool {
        let compiled = silly::access_log_compile(format, escape);
        if compiled.valid {
            return true;
        }
        if compiled.error_bytes > 0 {
            return access_log_fail_mark(result, mark, "invalid access-log format token");
        }
        return access_log_fail_mark(result, mark, "invalid access-log format");
    }

struct AccessLogRuleSpec {
    has_format: bool,
    escape: silly::AccessLogEscape,
    mark: ConfigMark,
}

fn push_access_log_rule(config: Config&, path: const u8[:], format: const u8[:],
    spec: AccessLogRuleSpec, result: ConfigResult&) -> bool {
        if !access_log_valid_path(path) {
            return access_log_fail_mark(result, spec.mark, "invalid access-log path");
        }
        if spec.has_format && !access_log_compile_check(format, spec.escape, spec.mark, result) {
            return false;
        }
        var rule = AccessLogRuleConfig {
            has_format: spec.has_format,
            escape: spec.escape,
            mark: spec.mark,
        };
        append_access_log_bytes(config, path, rule.path_start, rule.path_bytes);
        if spec.has_format {
            append_access_log_bytes(config, format, rule.format_start, rule.format_bytes);
        }
        config.access_logs.push(rule);
        return true;
    }

fn read_access_log_mapping(doc: YamlDocument&, node_id: i64, config: Config&,
    result: ConfigResult&) -> bool {
        let mark = access_log_node_mark(doc, node_id);
        var has_path = false;
        var path_node: i64 = -1;
        var has_format = false;
        var format_node: i64 = -1;
        var escape = silly::AccessLogEscape.Apache;
        var edge = doc.nodes[node_id].first;
        for step in doc.edges.len {
            if edge < 0 {
                break;
            }
            let key_node = doc.edges[edge].key;
            let val_node = doc.edges[edge].value;
            let key_name = yaml_text(doc, key_node);
            if key_name == "path" {
                if doc.nodes[val_node].kind != YamlKind.Scalar {
                    return access_log_fail_node(doc, val_node, result, "access-log.path must be a scalar");
                }
                has_path = true;
                path_node = val_node;
            } else if key_name == "format" {
                if doc.nodes[val_node].kind != YamlKind.Scalar {
                    return access_log_fail_node(doc, val_node, result, "access-log.format must be a scalar");
                }
                has_format = true;
                format_node = val_node;
            } else if key_name == "escape" {
                if doc.nodes[val_node].kind != YamlKind.Scalar {
                    return access_log_fail_node(doc, val_node, result, "access-log.escape must be a scalar");
                }
                let esc_text = yaml_text(doc, val_node);
                if esc_text == "apache" {
                    escape = silly::AccessLogEscape.Apache;
                } else if esc_text == "json" {
                    escape = silly::AccessLogEscape.JSON;
                } else {
                    return access_log_fail_node(doc, val_node, result,
                        "access-log.escape must be 'apache' or 'json'");
                }
            } else {
                return access_log_fail_node(doc, key_node, result,
                    "unknown access-log key");
            }
            edge = doc.edges[edge].next;
        }
        assert(edge < 0);
        if !has_path {
            return access_log_fail_mark(result, mark, "access-log mapping requires 'path'");
        }
        let path_text = yaml_text(doc, path_node);
        let format_text = if has_format {
            yaml_text(doc, format_node)
        } else {
            ""
        };
        return push_access_log_rule(config, path_text, format_text, AccessLogRuleSpec {
            has_format: has_format,
            escape: escape,
            mark: mark,
        }, result);
    }

fn read_access_log_entry(doc: YamlDocument&, val_node: i64, config: Config&,
    result: ConfigResult&) -> bool {
        let kind = doc.nodes[val_node].kind;
        if kind == YamlKind.Scalar {
            return push_access_log_rule(config, yaml_text(doc, val_node), "", AccessLogRuleSpec {
                has_format: false,
                escape: silly::AccessLogEscape.Apache,
                mark: access_log_node_mark(doc, val_node),
            }, result);
        }
        if kind == YamlKind.Mapping {
            return read_access_log_mapping(doc, val_node, config, result);
        }
        return access_log_fail_node(doc, val_node, result, "access-log entry must be a scalar or mapping");
    }

fn read_access_log_rules(doc: YamlDocument&, id: i64, config: Config&,
    result: ConfigResult&) -> bool {
        var edge = doc.nodes[id].first;
        for step in doc.edges.len {
            if edge < 0 {
                break;
            }
            let key = doc.edges[edge].key;
            let name = yaml_text(doc, key);
            if name == "access-log" {
                let val_node = doc.edges[edge].value;
                let kind = doc.nodes[val_node].kind;
                if kind == YamlKind.Sequence {
                    var item_edge = doc.nodes[val_node].first;
                    for item_step in doc.edges.len {
                        if item_edge < 0 {
                            break;
                        }
                        if !read_access_log_entry(doc, doc.edges[item_edge].value, config, result) {
                            return false;
                        }
                        item_edge = doc.edges[item_edge].next;
                    }
                    assert(item_edge < 0);
                } else if !read_access_log_entry(doc, val_node, config, result) {
                    return false;
                }
            }
            edge = doc.edges[edge].next;
        }
        assert(edge < 0);
        return true;
    }
