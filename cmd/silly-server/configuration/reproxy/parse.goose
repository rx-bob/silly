namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn clear_reproxy_config(config: Config&) {
    config.max_delegations = silly::DEFAULT_MAX_DELEGATIONS;
    config.max_delegations_mark = ConfigMark {
    };
    config.reproxy_declared = false;
    config.reproxy_enabled = false;
    config.reproxy_mark = ConfigMark {
    };
}

fn read_reproxy_flag(doc: YamlDocument&, node: i64, declared: bool&, enabled: bool&,
    mark: ConfigMark&, result: ConfigResult&) -> bool {
        let entry = member(doc, node, "reproxy");
        if entry < 0 {
            return true;
        }
        if !is_scalar(doc, entry) {
            return compile_error(result, doc, entry, "reproxy requires ON or OFF");
        }
        let text = yaml_text(doc, entry);
        if text == "ON" {
            declared = true;
            enabled = true;
            mark = config_mark(doc, entry);
            return true;
        }
        if text == "OFF" {
            declared = true;
            enabled = false;
            mark = config_mark(doc, entry);
            return true;
        }
        return compile_error(result, doc, entry, "reproxy requires ON or OFF");
    }

fn parse_reproxy_decimal(bytes: const u8[:], upper: i64) -> i64 {
    if bytes.len == 0 {
        return -1;
    }
    var value: i64 = 0;
    for byte in bytes {
        if byte < '0' || byte > '9' {
            return -1;
        }
        let digit = (byte - '0') as i64;
        if digit > upper || value > (upper - digit) / 10 {
            return -1;
        }
        value = value * 10 + digit;
    }
    return value;
}

fn read_max_delegations(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let node = member(doc, doc.root, "max-delegations");
    if node < 0 {
        return true;
    }
    if !is_scalar(doc, node) || doc.nodes[node].quoted {
        return compile_error(result, doc, node, "max-delegations requires an integer between 0 and 64");
    }
    let value = parse_reproxy_decimal(yaml_text(doc, node), silly::MAX_DELEGATIONS_CAP);
    if value < 0 || !silly::valid_max_delegations(value) {
        return compile_error(result, doc, node, "max-delegations requires an integer between 0 and 64");
    }
    config.max_delegations = value;
    config.max_delegations_mark = config_mark(doc, node);
    return true;
}

fn read_global_reproxy(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    if !read_max_delegations(doc, config, result) {
        return false;
    }
    return read_reproxy_flag(doc, doc.root, config.reproxy_declared, config.reproxy_enabled,
        config.reproxy_mark, result);
}

fn read_host_reproxy(doc: YamlDocument&, id: i64, host: HostConfig&, result: ConfigResult&) -> bool {
    return read_reproxy_flag(doc, id, host.reproxy_declared, host.reproxy_enabled,
        host.reproxy_mark, result);
}

fn read_path_reproxy(doc: YamlDocument&, id: i64, path: PathConfig&, result: ConfigResult&) -> bool {
    if !is_mapping(doc, id) {
        return true;
    }
    return read_reproxy_flag(doc, id, path.reproxy_declared, path.reproxy_enabled,
        path.reproxy_mark, result);
}
