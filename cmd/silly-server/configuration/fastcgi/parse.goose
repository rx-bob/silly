namespace standalone;

import config;
import configuration.members;
import configuration.types;
import silly;
import yaml.nodes;
import yaml.reader;

const FASTCGI_UNIX_PATH_MAX = 103;
const FASTCGI_TIMEOUT_MAX_MS = 3600000;
const FASTCGI_DOC_ROOT_MAX = 512;
const FASTCGI_SPAWN_CMD_MAX = 4096;
const FASTCGI_SPAWN_USER_MAX = 255;

fn parse_fastcgi_port_number(doc: YamlDocument&, id: i64) -> i32 {
    if !is_scalar(doc, id) || (doc.sources[doc.nodes[id].source].json_flow && doc.nodes[id].quoted) {
        return -1;
    }
    let bytes = yaml_text(doc, id);
    if bytes.len == 0 || bytes.len > 5 {
        return -1;
    }
    var value: i32 = 0;
    for b in bytes {
        if b < '0' || b > '9' {
            return -1;
        }
        value = value * 10 + (b - '0');
    }
    if value < 1 || value > 65535 {
        return -1;
    }
    return value;
}

fn parse_fastcgi_timeout(doc: YamlDocument&, id: i64, min_ms: i64, out_ms: i64&, result: ConfigResult&) -> bool {
    if !is_scalar(doc, id) || (doc.sources[doc.nodes[id].source].json_flow && doc.nodes[id].quoted) {
        return compile_error(result, doc, id, "fastcgi timeout must be an integer");
    }
    let bytes = yaml_text(doc, id);
    if bytes.len == 0 || bytes.len > 7 {
        return compile_error(result, doc, id, "fastcgi timeout out of range");
    }
    var value: i64 = 0;
    for b in bytes {
        if b < '0' || b > '9' {
            return compile_error(result, doc, id, "fastcgi timeout must be a non-negative integer");
        }
        value = value * 10 + (b - '0');
    }
    if value < min_ms || value > FASTCGI_TIMEOUT_MAX_MS {
        return compile_error(result, doc, id, "fastcgi timeout out of range");
    }
    out_ms = value;
    return true;
}

fn read_fastcgi_timeouts(doc: YamlDocument&, id: i64, settings: Settings&, result: ConfigResult&) -> bool {
    let fcgi_io = member(doc, id, "fastcgi.timeout.io");
    if fcgi_io >= 0 && !parse_fastcgi_timeout(doc, fcgi_io, 1, settings.fastcgi_timeout_io_ms, result) {
        return false;
    }
    let fcgi_ka = member(doc, id, "fastcgi.timeout.keepalive");
    if fcgi_ka >= 0 && !parse_fastcgi_timeout(doc, fcgi_ka, 0, settings.fastcgi_timeout_keepalive_ms, result) {
        return false;
    }
    return true;
}

fn has_nul_byte(bytes: u8[]) -> bool {
    for b in bytes {
        if b == 0 {
            return true;
        }
    }
    return false;
}

fn parse_fastcgi_document_root(doc: YamlDocument&, id: i64, out: u8[..512]&, result: ConfigResult&) -> bool {
    if !is_string(doc, id) {
        return compile_error(result, doc, id, "fastcgi.document_root must be a string");
    }
    let path = yaml_text(doc, id);
    if path.len == 0 || path.len > FASTCGI_DOC_ROOT_MAX || has_nul_byte(path) {
        return compile_error(result, doc, id, "fastcgi.document_root invalid");
    }
    out.clear();
    if !resolve_config_path(out, config_dir(yaml_source(doc, id)), path) {
        return compile_error(result, doc, id, "fastcgi.document_root path too long");
    }
    return true;
}

fn parse_fastcgi_send_delegated_uri(doc: YamlDocument&, id: i64, out: bool&, result: ConfigResult&) -> bool {
    if !is_scalar(doc, id) {
        return compile_error(result, doc, id, "fastcgi.send-delegated-uri must be ON or OFF");
    }
    let text = yaml_text(doc, id);
    if silly::header_name_equal(text, "ON") {
        out = true;
        return true;
    }
    if silly::header_name_equal(text, "OFF") {
        out = false;
        return true;
    }
    return compile_error(result, doc, id, "fastcgi.send-delegated-uri must be ON or OFF");
}

fn read_fastcgi_settings(doc: YamlDocument&, id: i64, settings: Settings&, result: ConfigResult&) -> bool {
    if !read_fastcgi_timeouts(doc, id, settings, result) {
        return false;
    }
    let doc_root = member(doc, id, "fastcgi.document_root");
    if doc_root >= 0 && !parse_fastcgi_document_root(doc, doc_root, settings.fastcgi_document_root, result) {
        return false;
    }
    let sdu = member(doc, id, "fastcgi.send-delegated-uri");
    if sdu >= 0 {
        if !parse_fastcgi_send_delegated_uri(doc, sdu, settings.fastcgi_send_delegated_uri, result) {
            return false;
        }
        settings.fastcgi_send_delegated_uri_set = true;
    }
    return true;
}

fn parse_fastcgi_spawn_command(doc: YamlDocument&, id: i64, out: FastCgiSpawnConfig&,
    result: ConfigResult&) -> bool {
        if !is_string(doc, id) {
            return compile_error(result, doc, id, "fastcgi.spawn command must be a string");
        }
        let cmd = yaml_text(doc, id);
        if cmd.len == 0 || cmd.len > FASTCGI_SPAWN_CMD_MAX || has_nul_byte(cmd) {
            return compile_error(result, doc, id, "fastcgi.spawn command invalid");
        }
        out.command.clear();
        for b in cmd {
            out.command.push(b);
        }
        return true;
    }

fn parse_fastcgi_spawn(doc: YamlDocument&, id: i64, out: FastCgiSpawnConfig&, result: ConfigResult&) -> bool {
    out = FastCgiSpawnConfig {
    };
    if is_scalar(doc, id) {
        return parse_fastcgi_spawn_command(doc, id, out, result);
    }
    if !is_mapping(doc, id) {
        return compile_error(result, doc, id, "fastcgi.spawn must be a string or mapping");
    }
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let key = yaml_text(doc, doc.edges[edge].key);
        if key != "command" && key != "user" {
            return compile_error(result, doc, doc.edges[edge].key, "unknown key in fastcgi.spawn");
        }
        edge = doc.edges[edge].next;
    }
    let cmd_node = member(doc, id, "command");
    if cmd_node < 0 {
        return compile_error(result, doc, id, "fastcgi.spawn requires command");
    }
    if !parse_fastcgi_spawn_command(doc, cmd_node, out, result) {
        return false;
    }
    let user_node = member(doc, id, "user");
    if user_node >= 0 {
        if !is_string(doc, user_node) {
            return compile_error(result, doc, user_node, "fastcgi.spawn user must be a string");
        }
        let user = yaml_text(doc, user_node);
        if user.len == 0 || user.len > FASTCGI_SPAWN_USER_MAX || has_nul_byte(user) {
            return compile_error(result, doc, user_node, "fastcgi.spawn user invalid");
        }
        out.has_user = true;
        for b in user {
            out.user.push(b);
        }
    }
    return true;
}

fn parse_fastcgi_unix_port(doc: YamlDocument&, port_node: i64, out: FastCgiEndpointConfig&,
    result: ConfigResult&) -> bool {
        if !is_scalar(doc, port_node) {
            return compile_error(result, doc, port_node, "fastcgi.connect unix port must be a path");
        }
        let path = yaml_text(doc, port_node);
        if path.len == 0 || path.len > FASTCGI_UNIX_PATH_MAX {
            return compile_error(result, doc, port_node, "fastcgi.connect unix path invalid length");
        }
        for b in path {
            if b == 0 {
                return compile_error(result, doc, port_node, "fastcgi.connect unix path contains NUL");
            }
        }
        out.kind = FastCgiConnectKind.Unix;
        for b in path {
            out.unix_path.push(b);
        }
        return true;
    }

fn parse_fastcgi_connect_mapping(doc: YamlDocument&, id: i64, out: FastCgiEndpointConfig&,
    result: ConfigResult&) -> bool {
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            let key = yaml_text(doc, doc.edges[edge].key);
            if key != "type" && key != "host" && key != "port" {
                return compile_error(result, doc, doc.edges[edge].key, "unknown key in fastcgi.connect");
            }
            edge = doc.edges[edge].next;
        }
        var is_unix = false;
        let type_node = member(doc, id, "type");
        if type_node >= 0 {
            if !is_scalar(doc, type_node) {
                return compile_error(result, doc, type_node, "fastcgi.connect type must be tcp or unix");
            }
            let type_text = yaml_text(doc, type_node);
            if type_text == "unix" {
                is_unix = true;
            } else if type_text != "tcp" {
                return compile_error(result, doc, type_node, "fastcgi.connect type must be tcp or unix");
            }
        }
        let port_node = member(doc, id, "port");
        if port_node < 0 {
            return compile_error(result, doc, id, "fastcgi.connect requires port");
        }
        if is_unix {
            return parse_fastcgi_unix_port(doc, port_node, out, result);
        }
        let host_node = member(doc, id, "host");
        if host_node >= 0 {
            if !is_scalar(doc, host_node) {
                return compile_error(result, doc, host_node, "fastcgi.connect host must be a string");
            }
            let host = yaml_text(doc, host_node);
            if host.len == 0 || host.len > 255 {
                return compile_error(result, doc, host_node, "fastcgi.connect host invalid length");
            }
            for b in host {
                out.host.push(b);
            }
        } else {
            for b in "127.0.0.1" {
                out.host.push(b);
            }
        }
        let port = parse_fastcgi_port_number(doc, port_node);
        if port < 0 {
            return compile_error(result, doc, port_node, "invalid fastcgi.connect port");
        }
        out.kind = FastCgiConnectKind.Tcp;
        out.port = port;
        return true;
    }

fn parse_fastcgi_connect(doc: YamlDocument&, id: i64, io_timeout_ms: i64, keepalive_timeout_ms: i64,
    out: FastCgiEndpointConfig&, result: ConfigResult&) -> bool {
        out = FastCgiEndpointConfig {
            io_timeout_ms: io_timeout_ms,
            keepalive_timeout_ms: keepalive_timeout_ms,
        };
        if is_scalar(doc, id) {
            let port = parse_fastcgi_port_number(doc, id);
            if port < 0 {
                return compile_error(result, doc, id, "invalid fastcgi.connect port");
            }
            out.kind = FastCgiConnectKind.Tcp;
            for b in "127.0.0.1" {
                out.host.push(b);
            }
            out.port = port;
            return true;
        }
        if !is_mapping(doc, id) {
            return compile_error(result, doc, id, "fastcgi.connect must be a port or mapping");
        }
        return parse_fastcgi_connect_mapping(doc, id, out, result);
    }
