namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

import os;

import directives;

let CONFIG_BYTES_MAX = 65536;
let CONFIG_PATH_BYTES_MAX = 4096;
let ADDRESS_BYTES_MAX = 46;
let HOST_BYTES_MAX = 255;

struct Config {
    address: u8[..46] = [],
    port: i32 = 8080,
    host: u8[..255] = [],
    root_path: u8[..4096] = [],
    tls_enabled: bool = false,
    tls_chain_path: u8[..4096] = [],
    tls_key_path: u8[..4096] = [],
}

struct ConfigResult {
    ok: bool = false,
    config: Config = Config {
    },
    error: const u8[:] = "",
    offset: i64 = -1,
}

fn config_error(message: const u8[:], offset: i64 = -1) -> ConfigResult {
    return ConfigResult {
        error: message,
        offset: offset,
    };
}

fn contains_nul(bytes: const u8[:]) -> bool {
    for byte in bytes {
        if byte == 0 {
            return true;
        }
    }
    return false;
}

fn copy_bounded<Buffer>(output: Buffer&, input: const u8[:], maximum: i64) -> bool {
    if input.len == 0 || input.len > maximum || contains_nul(input) {
        return false;
    }
    output.clear();
    output.append(input);
    return true;
}

fn member_known(object: silly::JsonValue, accepted: Directive[:]) -> bool {
    var it = silly::json_object(object);
    while true {
        let item = silly::next_json_member(it);
        if item.error != silly::JsonError.None {
            return false;
        }
        if !item.present {
            return true;
        }
        if !is_expected_directive(item.key, accepted) {
            return false;
        }
    }
    return false;
}

fn member_known_mapping(object: silly::JsonValue, names: const(const u8[:])[:]) -> bool {
    var it = silly::json_object(object);
    while true {
        let item = silly::next_json_member(it);
        if item.error != silly::JsonError.None {
            return false;
        }
        if !item.present {
            return true;
        }
        var known = false;
        for name in names {
            if item.key == name {
                known = true;
            }
        }
        if !known {
            return false;
        }
    }
    return false;
}

fn json_string_member(object: silly::JsonValue, name: const u8[:]) -> silly::JsonMember {
    return silly::json_member(object, name, silly::JsonDuplicate.Reject);
}

fn parse_integer(value: silly::JsonValue) -> i64, bool {
    if value.kind != silly::JsonKind.Number || value.raw.len == 0 {
        return 0, false;
    }
    var index: i64 = 0;
    var negative = false;
    if value.raw[index] == '-' {
        negative = true;
        index += 1;
    }
    if index >= value.raw.len {
        return 0, false;
    }
    var result: i64 = 0;
    while index < value.raw.len {
        let byte = value.raw[index];
        if byte < '0' || byte > '9' {
            return 0, false;
        }
        let digit = (byte - '0')as i64;
        if result > (9223372036854775807 - digit) / 10 {
            return 0, false;
        }
        result = result * 10 + digit;
        index += 1;
    }
    return if negative {
        -result
    } else {
        result
    }, true;
}

fn parse_listen(value: silly::JsonValue, config: Config&, config_path: const u8[:]) -> const u8[:] {
    if value.kind == silly::JsonKind.Number {
        let port, valid = parse_integer(value);
        if !valid || port < 1 || port > 65535 {
            return "listen port must be an integer from 1 through 65535";
        }
        config.address.append("127.0.0.1");
        config.port = port as i32;
        return "";
    }
    if value.kind != silly::JsonKind.Object {
        return "listen must be an object or integer port";
    }
    let names = ["host", "port", "ssl"];
    if !member_known_mapping(value, names) {
        return "listen contains an unknown or duplicate key";
    }
    let host = json_string_member(value, "host");
    let port_member = json_string_member(value, "port");
    if host.error == silly::JsonError.Duplicate || port_member.error == silly::JsonError.Duplicate {
        return "duplicate listen host or port";
    }
    if !host.present || !port_member.present {
        return "listen requires host and port";
    }
    if host.value.kind != silly::JsonKind.String {
        return "listen.host must be a numeric address string";
    }
    let address = silly::json_string(host.value).value;
    if !copy_bounded(config.address, address, ADDRESS_BYTES_MAX) {
        return "listen.host is empty, too long, or contains NUL";
    }
    let port, valid = parse_integer(port_member.value);
    if !valid || port < 1 || port > 65535 {
        return "listen.port must be an integer from 1 through 65535";
    }
    config.port = port as i32;
    let ssl_error = parse_tls_with_path(value, config, config_path);
    return ssl_error;
}

fn parse_tls_with_path(listen: silly::JsonValue, config: Config&, config_path: const u8[:]) -> const u8[:] {
    let ssl = json_string_member(listen, "ssl");
    if ssl.error == silly::JsonError.Duplicate {
        return "duplicate listen.ssl";
    }
    if !ssl.present {
        return "";
    }
    if ssl.value.kind != silly::JsonKind.Object {
        return "listen.ssl must be an object";
    }
    let names = ["certificate-file", "key-file"];
    if !member_known_mapping(ssl.value, names) {
        return "listen.ssl contains an unknown or duplicate key";
    }
    let certificate = json_string_member(ssl.value, "certificate-file");
    let key = json_string_member(ssl.value, "key-file");
    if certificate.error == silly::JsonError.Duplicate || key.error == silly::JsonError.Duplicate {
        return "duplicate listen.ssl credential key";
    }
    if !certificate.present || !key.present {
        return "listen.ssl requires certificate-file and key-file";
    }
    if certificate.value.kind != silly::JsonKind.String || key.value.kind != silly::JsonKind.String {
        return "listen.ssl credential paths must be strings";
    }
    let chain = silly::json_string(certificate.value).value;
    let private_key = silly::json_string(key.value).value;
    let base = config_dir(config_path);
    if !resolve_config_path(config.tls_chain_path, base, chain)
        || !resolve_config_path(config.tls_key_path, base, private_key) {
        return "listen.ssl credential path is empty, too long, or contains NUL";
    }
    config.tls_enabled = true;
    return "";
}

fn config_dir(path: const u8[:]) -> const u8[:] {
    var slash: i64 = -1;
    for index in path.len {
        if path[index] == '/' {
            slash = index;
        }
    }
    return if slash < 0 {
        ""
    } else {
        path[..slash + 1]
    };
}

fn resolve_config_path<Buffer>(output: Buffer&, base: const u8[:], path: const u8[:]) -> bool {
    if path.len == 0 || contains_nul(path) || path.len > CONFIG_PATH_BYTES_MAX {
        return false;
    }
    output.clear();
    if path[0] != '/' {
        if base.len > CONFIG_PATH_BYTES_MAX - path.len {
            return false;
        }
        output.append(base);
    }
    if path.len > CONFIG_PATH_BYTES_MAX - output.len {
        return false;
    }
    output.append(path);
    return true;
}

fn parse_hosts(value: silly::JsonValue, config: Config&, config_path: const u8[:]) -> const u8[:] {
    if value.kind != silly::JsonKind.Object {
        return "hosts must be an object";
    }
    var hosts = silly::json_object(value);
    let host = silly::next_json_member(hosts);
    if host.error != silly::JsonError.None || !host.present {
        return "hosts must contain exactly one host";
    }
    let extra = silly::next_json_member(hosts);
    if extra.error != silly::JsonError.None || extra.present {
        return "hosts must contain exactly one host";
    }
    if host.key.len == 0 || host.key.len > HOST_BYTES_MAX || contains_nul(host.key) {
        return "hosts key must be a valid nonempty host name";
    }
    if host.value.kind != silly::JsonKind.Object {
        return "host configuration must be an object";
    }
    let host_names: Directive[1] = [Directive.Paths];
    if !member_known(host.value, host_names) {
        return "host contains an unknown or duplicate key";
    }
    let paths = directive_member(host.value, Directive.Paths);
    if paths.error == silly::JsonError.Duplicate {
        return "duplicate hosts path map";
    }
    if !paths.present || paths.value.kind != silly::JsonKind.Object {
        return "host requires a paths object";
    }
    let path_names = ["/"];
    if !member_known_mapping(paths.value, path_names) {
        return "paths supports only one / entry";
    }
    let root = json_string_member(paths.value, "/");
    if root.error == silly::JsonError.Duplicate {
        return "duplicate paths / entry";
    }
    if !root.present || root.value.kind != silly::JsonKind.Object {
        return "paths requires one / object";
    }
    let mount_names: Directive[1] = [Directive.FileDir];
    if !member_known(root.value, mount_names) {
        return "path / contains an unknown or duplicate key";
    }
    let directory = directive_member(root.value, Directive.FileDir);
    if directory.error == silly::JsonError.Duplicate {
        return "duplicate file.dir";
    }
    if !directory.present || directory.value.kind != silly::JsonKind.String {
        return "path / requires a file.dir string";
    }
    let file_dir = silly::json_string(directory.value).value;
    if file_dir.len == 0 || contains_nul(file_dir) {
        return "file.dir must be a nonempty path without NUL";
    }
    if !copy_bounded(config.host, host.key, HOST_BYTES_MAX)
        || !resolve_config_path(config.root_path, config_dir(config_path), file_dir) {
        return "host or file.dir path is too long or contains NUL";
    }
    return "";
}

fn parse_config(path: const u8[:], input: const u8[:]) -> ConfigResult {
    if path.len == 0 || path.len > CONFIG_PATH_BYTES_MAX || contains_nul(path) {
        return config_error("configuration path is empty, too long, or contains NUL");
    }
    if input.len > CONFIG_BYTES_MAX {
        return config_error("configuration exceeds the 65536 byte limit");
    }
    var decoded: u8[>..] = [];
    let document = silly::parse_json(input, decoded, silly::JsonLimits {
            body_bytes_max: CONFIG_BYTES_MAX,
            decoded_bytes_max: CONFIG_BYTES_MAX,
            depth_max: 8,
            collection_max: 32,
        });
    if document.error != silly::JsonError.None {
        return config_error("configuration is not valid bounded JSON-flow YAML", document.error_at);
    }
    if document.value.kind != silly::JsonKind.Object {
        return config_error("configuration root must be an object", document.value.offset);
    }
    let names: Directive[2] = [Directive.Listen, Directive.Hosts];
    if !member_known(document.value, names) {
        return config_error("configuration contains an unknown or duplicate key");
    }
    let listen = directive_member(document.value, Directive.Listen);
    let hosts = directive_member(document.value, Directive.Hosts);
    if listen.error == silly::JsonError.Duplicate || hosts.error == silly::JsonError.Duplicate {
        return config_error("configuration contains a duplicate key");
    }
    if !listen.present || !hosts.present {
        return config_error("configuration requires listen and hosts");
    }
    var config = Config {
    };
    let listen_error = parse_listen(listen.value, config, path);
    if listen_error.len > 0 {
        return config_error(listen_error, listen.value.offset);
    }
    if !silly_transport::valid_numeric_address(config.address) {
        return config_error("listen.host must be a valid numeric IPv4 or IPv6 address", listen.value.offset);
    }
    let hosts_error = parse_hosts(hosts.value, config, path);
    if hosts_error.len > 0 {
        return config_error(hosts_error, hosts.value.offset);
    }
    return ConfigResult {
        ok: true,
        config: config,
    };
}

fn load_config(path: const u8[:]) -> ConfigResult {
    if path.len == 0 || path.len > CONFIG_PATH_BYTES_MAX || contains_nul(path) {
        return config_error("configuration path is empty, too long, or contains NUL");
    }
    var bytes: u8[>..] = [];
    let count = read_file(path, 0, CONFIG_BYTES_MAX + 1, bytes);
    if count < 0 {
        return config_error("cannot read configuration file");
    }
    if count > CONFIG_BYTES_MAX {
        return config_error("configuration exceeds the 65536 byte limit");
    }
    return parse_config(path, bytes);
}
