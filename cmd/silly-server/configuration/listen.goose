namespace standalone;

import silly from "../../..";

import config;
import configuration.members;
import yaml.reader;

fn read_port(doc: YamlDocument&, id: i64) -> i32 {
    if !is_scalar(doc, id) {
        return 0;
    }
    if doc.sources[doc.nodes[id].source].json_flow && doc.nodes[id].quoted {
        return 0;
    }
    let bytes = yaml_text(doc, id);
    var port = 0;
    for byte in bytes {
        if byte < '0' || byte > '9' {
            return 0;
        }
        port = port * 10 + (byte - '0');
        if port > 65535 {
            return 0;
        }
    }
    return port as i32;
}

fn read_resource<Buffer>(doc: YamlDocument&, id: i64, output: Buffer&) -> bool {
    return is_string(doc, id) && resolve_config_path(output, config_dir(yaml_source(doc, id)), yaml_text(doc, id));
}

fn read_listener(doc: YamlDocument&, id: i64, config: Config&) -> bool {
    if is_scalar(doc, id) {
        config.port = read_port(doc, id);
        config.address.append("127.0.0.1");
        return config.port > 0;
    }
    if !allowed_members(doc, id, ["host", "port", "ssl"]) {
        return false;
    }
    let address = member(doc, id, "host");
    if !is_string(doc, address) || !copy_bounded(config.address, yaml_text(doc, address), ADDRESS_BYTES_MAX)
        || !silly_transport::valid_numeric_address(config.address) {
        return false;
    }
    config.port = read_port(doc, member(doc, id, "port"));
    if config.port == 0 {
        return false;
    }
    let tls = member(doc, id, "ssl");
    if tls < 0 {
        return true;
    }
    config.tls_enabled = true;
    config.tls_mark = config_mark(doc, tls);
    return allowed_members(doc, tls, ["certificate-file", "key-file"])
        && read_resource(doc, member(doc, tls, "certificate-file"), config.tls_chain_path)
        && read_resource(doc, member(doc, tls, "key-file"), config.tls_key_path);
}

fn equivalent_listener(a: Config&, b: Config&) -> bool {
    return a.address == b.address && a.port == b.port && a.tls_enabled == b.tls_enabled
        && a.tls_chain_path == b.tls_chain_path && a.tls_key_path == b.tls_key_path;
}

fn merge_listener(doc: YamlDocument&, id: i64, config: Config&) -> bool {
    var candidate = Config {
    };
    if !read_listener(doc, id, candidate) {
        return false;
    }
    if config.address.len > 0 {
        return equivalent_listener(config, candidate);
    }
    config.address = candidate.address;
    config.port = candidate.port;
    config.tls_enabled = candidate.tls_enabled;
    config.tls_mark = candidate.tls_mark;
    config.tls_chain_path = candidate.tls_chain_path;
    config.tls_key_path = candidate.tls_key_path;
    return true;
}
