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
        let text = if is_scalar(doc, entry) {
            yaml_text(doc, entry)
        } else {
            ""
        };
        if text != "ON" && text != "OFF" {
            return compile_error(result, doc, entry, "reproxy requires ON or OFF");
        }
        declared = true;
        enabled = text == "ON";
        mark = config_mark(doc, entry);
        return true;
    }

fn read_max_delegations(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let node = member(doc, doc.root, "max-delegations");
    if node < 0 {
        return true;
    }
    let value = if !is_scalar(doc, node) || doc.nodes[node].quoted {
        -1
    } else {
        read_bounded_decimal(doc, node, silly::MAX_DELEGATIONS_CAP)
    };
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
