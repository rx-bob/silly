namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

extern fn basic_auth_read_file_range(
    path: const u8[:],
    offset: i64,
    max_len: i64,
    out: u8[>..]&,
) -> i64 = "gs_os_read_file_range";

fn clear_basic_auth_config(config: Config&) {
    config.basic_auth_configs.clear();
    config.basic_auth_bytes.clear();
    config.global_basic_auth_id = -1;
}

fn append_basic_auth_bytes(
    config: Config&,
    data: const u8[:],
    start_out: i64&,
    len_out: i64&,
) -> bool {
    let n = data.len;
    if n == 0 {
        start_out = 0;
        len_out = 0;
        return true;
    }
    var i: i64 = 0;
    while i + n <= config.basic_auth_bytes.len {
        var matched = true;
        for j in n {
            if config.basic_auth_bytes[i + j] != data[j] {
                matched = false;
                break;
            }
        }
        if matched {
            start_out = i;
            len_out = n;
            return true;
        }
        i = i + 1;
    }
    if config.basic_auth_bytes.len + n > CONFIG_BASIC_AUTH_BYTES_MAX {
        return false;
    }
    start_out = config.basic_auth_bytes.len;
    len_out = n;
    config.basic_auth_bytes.append(data);
    return true;
}

fn push_basic_auth_rule(
    config: Config&,
    doc: YamlDocument&,
    node_id: i64,
    rule: BasicAuthRuleConfig,
    result: ConfigResult&,
    out_id: i64&,
) -> bool {
    if config.basic_auth_configs.len >= CONFIG_BASIC_AUTH_RULES_MAX {
        return compile_error(result, doc, node_id, "basic-auth rule budget exceeded");
    }
    out_id = config.basic_auth_configs.len;
    config.basic_auth_configs.push(rule);
    return true;
}

fn compile_basic_auth_mapping(
    config: Config&,
    doc: YamlDocument&,
    node_id: i64,
    result: ConfigResult&,
    out_id: i64&,
) -> bool {
    var file_id: i64 = -1;
    var realm_id: i64 = -1;
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let val_id = doc.edges[edge].value;
        let key = yaml_text(doc, k);
        if key == "file" {
            file_id = val_id;
        } else if key == "realm" {
            realm_id = val_id;
        } else {
            return compile_error(result, doc, k, "unknown key in basic-auth");
        }
        edge = doc.edges[edge].next;
    }
    if file_id < 0 || !is_string(doc, file_id) {
        return compile_error(result, doc, node_id, "basic-auth requires a string file");
    }
    if realm_id < 0 || !is_string(doc, realm_id) {
        return compile_error(result, doc, node_id, "basic-auth requires a string realm");
    }
    let realm = yaml_text(doc, realm_id);
    if !silly::valid_basic_auth_realm(realm) {
        return compile_error(result, doc, realm_id, "invalid basic-auth realm");
    }
    var resolved: u8[..CONFIG_PATH_BYTES_MAX] = [];
    if !resolve_config_path(resolved, config_dir(yaml_source(doc, file_id)), yaml_text(doc, file_id)) {
        return compile_error(result, doc, file_id, "invalid basic-auth file path");
    }
    var file_bytes: u8[>..] = [];
    let n = basic_auth_read_file_range(resolved[..], 0, silly::BASIC_AUTH_FILE_BYTES_MAX + 1, file_bytes);
    if n < 0 {
        return compile_error(result, doc, file_id, "failed to read basic-auth htpasswd file");
    }
    if n > silly::BASIC_AUTH_FILE_BYTES_MAX {
        return compile_error(result, doc, file_id, "basic-auth htpasswd file too large");
    }
    let parsed = silly::parse_htpasswd_bytes(file_bytes[..]);
    if parsed.error != silly::BasicAuthError.None {
        return compile_error(result, doc, file_id, "invalid basic-auth htpasswd file");
    }
    var realm_start: i64 = 0;
    var realm_bytes: i64 = 0;
    if !append_basic_auth_bytes(config, realm, realm_start, realm_bytes) {
        return compile_error(result, doc, realm_id, "basic-auth bytes budget exceeded");
    }
    var file_start: i64 = 0;
    var file_len: i64 = 0;
    if !append_basic_auth_bytes(config, file_bytes[..], file_start, file_len) {
        return compile_error(result, doc, file_id, "basic-auth bytes budget exceeded");
    }
    return push_basic_auth_rule(
        config,
        doc,
        node_id,
        BasicAuthRuleConfig {
            off: false,
            realm_start: realm_start,
            realm_bytes: realm_bytes,
            file_bytes_start: file_start,
            file_bytes_len: file_len,
            mark: config_mark(doc, node_id),
        },
        result,
        out_id,
    );
}

fn compile_basic_auth_node(
    config: Config&,
    doc: YamlDocument&,
    node_id: i64,
    result: ConfigResult&,
    out_id: i64&,
) -> bool {
    if is_scalar(doc, node_id) {
        let scalar_text = yaml_text(doc, node_id);
        if is_string(doc, node_id) && (scalar_text == "OFF" || scalar_text == "off") {
            return push_basic_auth_rule(
                config,
                doc,
                node_id,
                BasicAuthRuleConfig {
                    off: true,
                    mark: config_mark(doc, node_id),
                },
                result,
                out_id,
            );
        }
        return compile_error(result, doc, node_id, "basic-auth scalar must be OFF");
    }
    if is_mapping(doc, node_id) {
        return compile_basic_auth_mapping(config, doc, node_id, result, out_id);
    }
    return compile_error(result, doc, node_id, "basic-auth must be OFF or a mapping");
}

fn read_global_basic_auth(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let id = member(doc, doc.root, "basic-auth");
    if id < 0 {
        return true;
    }
    return compile_basic_auth_node(config, doc, id, result, config.global_basic_auth_id);
}

fn read_host_basic_auth(
    doc: YamlDocument&,
    host_id: i64,
    config: Config&,
    host: HostConfig&,
    result: ConfigResult&,
) -> bool {
    let id = member(doc, host_id, "basic-auth");
    if id < 0 {
        return true;
    }
    return compile_basic_auth_node(config, doc, id, result, host.basic_auth_id);
}

fn read_path_basic_auth(
    doc: YamlDocument&,
    path_id: i64,
    config: Config&,
    path: PathConfig&,
    result: ConfigResult&,
) -> bool {
    let id = member(doc, path_id, "basic-auth");
    if id < 0 {
        return true;
    }
    return compile_basic_auth_node(config, doc, id, result, path.basic_auth_id);
}
