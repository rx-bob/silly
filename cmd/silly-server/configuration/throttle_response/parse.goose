namespace standalone;

import silly from "../../../..";

import config;
import configuration.throttle_response.types;
import configuration.types;
import yaml.reader;

fn clear_throttle_response_config(config: Config&) {
    config.throttle_response_configs.clear();
    config.global_throttle_response_id = -1;
}

fn read_throttle_response_node(
    doc: YamlDocument&,
    node: i64,
    config: Config&,
    result: ConfigResult&,
    out_id: i64&
) -> bool {
    if !is_scalar(doc, node) {
        return compile_error(result, doc, node, "throttle-response requires ON or OFF");
    }
    let text = yaml_text(doc, node);
    var enabled = false;
    if silly::header_name_equal(text, "ON") {
        enabled = true;
    } else if silly::header_name_equal(text, "OFF") {
        enabled = false;
    } else {
        return compile_error(result, doc, node, "throttle-response requires ON or OFF");
    }
    if config.throttle_response_configs.len >= CONFIG_THROTTLE_RESPONSE_RULES_MAX {
        return compile_error(result, doc, node, "too many throttle-response declarations");
    }
    out_id = config.throttle_response_configs.len;
    config.throttle_response_configs.push(ThrottleResponseRuleConfig {
        enabled: enabled,
        mark: config_mark(doc, node),
    });
    return true;
}

fn read_global_throttle_response(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let node = member(doc, doc.root, "throttle-response");
    if node < 0 {
        return true;
    }
    return read_throttle_response_node(doc, node, config, result, config.global_throttle_response_id);
}

fn read_host_throttle_response(
    doc: YamlDocument&,
    id: i64,
    config: Config&,
    host: HostConfig&,
    result: ConfigResult&
) -> bool {
    let node = member(doc, id, "throttle-response");
    if node < 0 {
        return true;
    }
    return read_throttle_response_node(doc, node, config, result, host.throttle_response_id);
}

fn read_path_throttle_response(
    doc: YamlDocument&,
    id: i64,
    config: Config&,
    path: PathConfig&,
    result: ConfigResult&
) -> bool {
    let node = member(doc, id, "throttle-response");
    if node < 0 {
        return true;
    }
    return read_throttle_response_node(doc, node, config, result, path.throttle_response_id);
}
