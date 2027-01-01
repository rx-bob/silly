namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.request_env.types;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn clear_env_config(config: Config&) {
    config.env_rules.clear();
    config.env_bytes.clear();
    config.global_env_start = 0;
    config.global_env_count = 0;
}

fn end_global_env_scope(config: Config&) {
    config.global_env_count = config.env_rules.len - config.global_env_start;
}

fn end_host_env_scope(host: HostConfig&, config: Config&) {
    host.env_count = config.env_rules.len - host.env_start;
}

fn end_path_env_scope(path: PathConfig&, config: Config&) {
    path.env_count = config.env_rules.len - path.env_start;
}

fn append_env_rule(doc: YamlDocument&, mark_node: i64, unset: bool, name: const u8[:],
    value: const u8[:], config: Config&) -> i32 {
        if !silly::valid_request_env_name(name) {
            return 1;
        }
        if !unset && !silly::valid_request_env_value(value) {
            return 2;
        }
        if config.env_rules.len >= CONFIG_ENV_RULES_MAX {
            return 3;
        }
        if config.env_bytes.len > CONFIG_ENV_BYTES_MAX
            || name.len > CONFIG_ENV_BYTES_MAX - config.env_bytes.len
            || value.len > CONFIG_ENV_BYTES_MAX - config.env_bytes.len - name.len {
                return 4;
        }
        let name_start = config.env_bytes.len;
        config.env_bytes.append(name);
        let value_start = config.env_bytes.len;
        config.env_bytes.append(value);
        config.env_rules.push(RequestEnvRuleConfig {
            unset: unset,
            name_start: name_start,
            name_bytes: name.len,
            value_start: value_start,
            value_bytes: value.len,
            mark: config_mark(doc, mark_node),
        });
        return 0;
    }

fn report_env_rule_error(doc: YamlDocument&, node: i64, code: i32, result: ConfigResult&) -> bool {
    if code == 0 {
        return true;
    }
    if code == 1 {
        return compile_error(result, doc, node, "invalid request environment variable name");
    }
    if code == 2 {
        return compile_error(result, doc, node, "invalid request environment variable value");
    }
    return compile_error(result, doc, node, "request environment rule budget exceeded");
}

fn validate_unsetenv_node(doc: YamlDocument&, node: i64, result: ConfigResult&) -> bool {
    if is_string(doc, node) {
        if !silly::valid_request_env_name(yaml_text(doc, node)) {
            return compile_error(result, doc, node, "invalid request environment variable name");
        }
        return true;
    }
    if is_sequence(doc, node) {
        var edge = doc.nodes[node].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if !is_string(doc, item) {
                return compile_error(result, doc, item, "unsetenv sequence entries must be strings");
            }
            if !silly::valid_request_env_name(yaml_text(doc, item)) {
                return compile_error(result, doc, item, "invalid request environment variable name");
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }
    return compile_error(result, doc, node, "unsetenv requires a string or sequence of strings");
}

fn validate_setenv_node(doc: YamlDocument&, node: i64, result: ConfigResult&) -> bool {
    if !is_mapping(doc, node) {
        return compile_error(result, doc, node, "setenv requires a mapping of name to string value");
    }
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let key = doc.edges[edge].key;
        let val = doc.edges[edge].value;
        if !is_string(doc, key) {
            return compile_error(result, doc, key, "setenv keys must be strings");
        }
        if !is_string(doc, val) {
            return compile_error(result, doc, val, "setenv values must be strings");
        }
        if !silly::valid_request_env_name(yaml_text(doc, key)) {
            return compile_error(result, doc, key, "invalid request environment variable name");
        }
        if !silly::valid_request_env_value(yaml_text(doc, val)) {
            return compile_error(result, doc, val, "invalid request environment variable value");
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn read_unsetenv_rule(doc: YamlDocument&, node: i64, config: Config&, result: ConfigResult&) -> bool {
    if !validate_unsetenv_node(doc, node, result) {
        return false;
    }
    if is_string(doc, node) {
        let code = append_env_rule(doc, node, true, yaml_text(doc, node), "", config);
        return report_env_rule_error(doc, node, code, result);
    }
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let item = doc.edges[edge].value;
        let code = append_env_rule(doc, item, true, yaml_text(doc, item), "", config);
        if !report_env_rule_error(doc, item, code, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn read_setenv_rule(doc: YamlDocument&, node: i64, config: Config&, result: ConfigResult&) -> bool {
    if !validate_setenv_node(doc, node, result) {
        return false;
    }
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let key = doc.edges[edge].key;
        let val = doc.edges[edge].value;
        let code = append_env_rule(doc, key, false, yaml_text(doc, key), yaml_text(doc, val), config);
        if !report_env_rule_error(doc, val, code, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn read_env_rules(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    let unset_node = member(doc, id, "unsetenv");
    if unset_node >= 0 && !read_unsetenv_rule(doc, unset_node, config, result) {
        return false;
    }
    let set_node = member(doc, id, "setenv");
    if set_node >= 0 && !read_setenv_rule(doc, set_node, config, result) {
        return false;
    }
    return true;
}
