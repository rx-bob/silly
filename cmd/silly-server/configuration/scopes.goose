namespace standalone;

import silly from "../../..";

import std;

import config;
import configuration.acme;
import configuration.extensions;
import configuration.listen;
import configuration.members;
import configuration.ocsp;
import configuration.tickets;
import configuration.types;
import directives;
import yaml.reader;

fn header_ascii_equal_folded(value: const u8[:], upper: const u8[:]) -> bool {
    if value.len != upper.len {
        return false;
    }
    for index in value.len {
        var byte = value[index];
        if byte >= 'a' && byte <= 'z' {
            byte -= 32;
        }
        if byte != upper[index] {
            return false;
        }
    }
    return true;
}

fn header_name_allowed(name: const u8[:]) -> bool {
    if !silly::valid_header_name(name) {
        return false;
    }
    for protected in["CONTENT-LENGTH", "TRANSFER-ENCODING", "CONNECTION", "TRAILER", "UPGRADE",
        "TE", "KEEP-ALIVE", "PROXY-CONNECTION", "HTTP2-SETTINGS", "SERVER", "DATE"] {
        if header_ascii_equal_folded(name, protected) {
            return false;
        }
    }
    return true;
}

fn header_operation(name: const u8[:]) -> silly::HeaderRewrite {
    if name == "header.add" {
        return silly::HeaderRewrite.Add;
    }
    if name == "header.append" {
        return silly::HeaderRewrite.Append;
    }
    if name == "header.merge" {
        return silly::HeaderRewrite.Merge;
    }
    if name == "header.set" {
        return silly::HeaderRewrite.Set;
    }
    if name == "header.setifempty" {
        return silly::HeaderRewrite.SetIfEmpty;
    }
    if name == "header.unset" {
        return silly::HeaderRewrite.Unset;
    }
    return silly::HeaderRewrite.UnsetUnless;
}

fn header_phase(doc: YamlDocument&, id: i64, phase: silly::HeaderRewritePhase&, result: ConfigResult&) -> bool {
    if !is_string(doc, id) {
        return compile_error(result, doc, id, "header when requires final, early or all");
    }
    let value = yaml_text(doc, id);
    if header_ascii_equal_folded(value, "FINAL") {
        phase = silly::HeaderRewritePhase.Final;
    } else if header_ascii_equal_folded(value, "EARLY") {
        phase = silly::HeaderRewritePhase.Early;
    } else if header_ascii_equal_folded(value, "ALL") {
        phase = silly::HeaderRewritePhase.All;
    } else {
        return compile_error(result, doc, id, "header when requires final, early or all");
    }
    return true;
}

fn append_header_name(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    if !is_string(doc, id) {
        return compile_error(result, doc, id, "header name must be a string");
    }
    let name = yaml_text(doc, id);
    if !header_name_allowed(name) {
        return compile_error(result, doc, id, "invalid or protected response header name");
    }
    if config.header_names.len >= CONFIG_HEADER_REWRITES_MAX || name.len > CONFIG_HEADER_REWRITE_BYTES_MAX
        || config.header_bytes.len > CONFIG_HEADER_REWRITE_BYTES_MAX - name.len {
        return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
    }
    let start = config.header_bytes.len;
    config.header_bytes.append(name);
    config.header_names.push(HeaderNameConfig {
            start: start,
            bytes: name.len
        });
    return true;
}

fn append_header_value(doc: YamlDocument&, id: i64, operation: silly::HeaderRewrite,
    phase: silly::HeaderRewritePhase, config: Config&, result: ConfigResult&) -> bool {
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
    if !header_name_allowed(name) {
        return compile_error(result, doc, id, "invalid or protected response header name");
    }
    var value_start = name_end + 1;
    var value_end = operand.len;
    while value_start < value_end && (operand[value_start] == ' ' || operand[value_start] == '\t') {
        value_start += 1;
    }
    while value_end > value_start && (operand[value_end - 1] == ' ' || operand[value_end - 1] == '\t') {
        value_end -= 1;
    }
    let value = operand[value_start..value_end];
    if !silly::valid_header_value(value) {
        return compile_error(result, doc, id, "invalid response header value");
    }
    if config.header_rewrites.len >= CONFIG_HEADER_REWRITES_MAX || name.len + value.len > CONFIG_HEADER_REWRITE_BYTES_MAX
        || config.header_bytes.len > CONFIG_HEADER_REWRITE_BYTES_MAX - name.len - value.len {
        return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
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
    config.header_rewrites.push(HeaderRewriteConfig {
            operation: operation,
            phase: phase,
            names_start: name_index,
            names_count: 1,
            value_start: stored_value_start,
            value_bytes: value.len,
            mark: config_mark(doc, id),
        });
    return true;
}

fn append_header_name_operation(doc: YamlDocument&, id: i64, operation: silly::HeaderRewrite,
    phase: silly::HeaderRewritePhase, config: Config&, result: ConfigResult&) -> bool {
    let names_start = config.header_names.len;
    if is_sequence(doc, id) {
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if !append_header_name(doc, item, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
    } else if !append_header_name(doc, id, config, result) {
        return false;
    }
    let count = config.header_names.len - names_start;
    if operation == silly::HeaderRewrite.UnsetUnless {
        if count == 0 && !is_sequence(doc, id) {
            return compile_error(result, doc, id, "header.unsetunless requires a name or sequence of names");
        }
        if config.header_rewrites.len >= CONFIG_HEADER_REWRITES_MAX {
            return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
        }
        config.header_rewrites.push(HeaderRewriteConfig {
                operation: operation,
                phase: phase,
                names_start: names_start,
                names_count: count,
                mark: config_mark(doc, id),
            });
    } else {
        for index in count {
            if config.header_rewrites.len >= CONFIG_HEADER_REWRITES_MAX {
                return compile_error(result, doc, id, "response header rewrite configuration budget exceeded");
            }
            config.header_rewrites.push(HeaderRewriteConfig {
                    operation: operation,
                    phase: phase,
                    names_start: names_start + index,
                    names_count: 1,
                    mark: config_mark(doc, id),
                });
        }
    }
    return true;
}

fn read_header_directive(doc: YamlDocument&, key: i64, id: i64, config: Config&, result: ConfigResult&) -> bool {
    let operation = header_operation(yaml_text(doc, key));
    var phase = silly::HeaderRewritePhase.Final;
    var operands = id;
    if is_mapping(doc, id) {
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
    if operation == silly::HeaderRewrite.Unset || operation == silly::HeaderRewrite.UnsetUnless {
        return append_header_name_operation(doc, operands, operation, phase, config, result);
    }
    if is_sequence(doc, operands) {
        var edge = doc.nodes[operands].first;
        while edge >= 0 {
            if !append_header_value(doc, doc.edges[edge].value, operation, phase, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }
    return append_header_value(doc, operands, operation, phase, config, result);
}

fn read_header_rules(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let key = doc.edges[edge].key;
        let name = yaml_text(doc, key);
        if starts_with(name, "header.") && !read_header_directive(doc, key, doc.edges[edge].value, config, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn ascii_equal_folded(value: const u8[:], expected: const u8[:]) -> bool {
    if value.len != expected.len {
        return false;
    }
    for index in value.len {
        var byte = value[index];
        if byte >= 'a' && byte <= 'z' {
            byte -= 32;
        }
        if byte != expected[index] {
            return false;
        }
    }
    return true;
}

fn read_response_identity(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let name = member(doc, doc.root, "server-name");
    if name >= 0 {
        config.response_name_mark = config_mark(doc, name);
        let value = yaml_text(doc, name);
        if !is_scalar(doc, name) || value.len > SERVER_NAME_BYTES_MAX || !silly::valid_header_value(value) {
            return compile_error(result, doc, name,
                "server-name requires a valid header field value within the 255 byte limit");
        }
        config.response_name.clear();
        config.response_name.append(value);
        config.response_name_explicit = true;
    }
    let mode = member(doc, doc.root, "send-server-name");
    if mode >= 0 {
        config.response_name_mode_mark = config_mark(doc, mode);
        if !is_scalar(doc, mode) {
            return compile_error(result, doc, mode, "send-server-name requires ON, OFF or PRESERVE");
        }
        let value = yaml_text(doc, mode);
        if ascii_equal_folded(value, "ON") {
            config.response_name_mode = silly::ServerNameMode.On;
        } else if ascii_equal_folded(value, "OFF") {
            config.response_name_mode = silly::ServerNameMode.Off;
        } else if ascii_equal_folded(value, "PRESERVE") {
            config.response_name_mode = silly::ServerNameMode.Preserve;
        } else {
            return compile_error(result, doc, mode, "send-server-name requires ON, OFF or PRESERVE");
        }
    }
    let missing_date = member(doc, doc.root, "proxy.emit-missing-date-header");
    if missing_date >= 0 {
        config.emit_missing_proxy_date_mark = config_mark(doc, missing_date);
        if !is_scalar(doc, missing_date) {
            return compile_error(result, doc, missing_date,
                "proxy.emit-missing-date-header requires ON or OFF");
        }
        let value = yaml_text(doc, missing_date);
        if ascii_equal_folded(value, "ON") {
            config.emit_missing_proxy_date = true;
        } else if ascii_equal_folded(value, "OFF") {
            config.emit_missing_proxy_date = false;
        } else {
            return compile_error(result, doc, missing_date,
                "proxy.emit-missing-date-header requires ON or OFF");
        }
    }
    return true;
}

fn read_process_policy(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let log = member(doc, doc.root, "error-log");
    if log >= 0 {
        let text = yaml_text(doc, log);
        if !is_string(doc, log) || !copy_bounded(config.error_log, text, CONFIG_PATH_BYTES_MAX - 1)
            || starts_with(text, "|") {
            return compile_error(result, doc, log, "error-log requires a file path; pipes are unsupported");
        }
    }
    let pid = member(doc, doc.root, "pid-file");
    if pid >= 0 {
        config.pid_mark = config_mark(doc, pid);
        if !is_string(doc, pid) || !copy_bounded(config.pid_path, yaml_text(doc, pid), CONFIG_PATH_BYTES_MAX - 1) {
            return compile_error(result, doc, pid, "pid-file requires a nonempty path without NUL");
        }
    }
    let handler = member(doc, doc.root, "crash-handler");
    if handler >= 0 {
        config.crash_mark = config_mark(doc, handler);
        if !is_string(doc, handler)
            || !resolve_config_path(config.crash_path, config_dir(yaml_source(doc, handler)), yaml_text(doc, handler))
            || config.crash_path.len >= CONFIG_PATH_BYTES_MAX {
            return compile_error(result, doc, handler, "crash-handler requires a nonempty executable path without NUL");
        }
    }
    let wait = member(doc, doc.root, "crash-handler.wait-pipe-close");
    if wait >= 0 {
        config.crash_wait_mark = config_mark(doc, wait);
        if !is_string(doc, wait) {
            return compile_error(result, doc, wait, "crash-handler.wait-pipe-close requires ON or OFF");
        }
        var value: u8[..3] = [];
        let input = yaml_text(doc, wait);
        if input.len > 3 {
            return compile_error(result, doc, wait, "crash-handler.wait-pipe-close requires ON or OFF");
        }
        for byte in input {
            value.push(if byte >= 'a' && byte <= 'z' {
                    byte - 32
                } else {
                    byte
                });
        }
        if value != "ON" && value != "OFF" {
            return compile_error(result, doc, wait, "crash-handler.wait-pipe-close requires ON or OFF");
        }
        config.crash_wait = value == "ON";
    }
    return true;
}

fn read_privilege_policy(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let user = member(doc, doc.root, "user");
    if user >= 0 {
        config.user_mark = config_mark(doc, user);
        if !is_string(doc, user) || !copy_bounded(config.user_name, yaml_text(doc, user), ACCOUNT_NAME_BYTES_MAX) {
            return compile_error(result, doc, user, "user requires a nonempty account name within the 255 byte limit");
        }
    }
    let capabilities = member(doc, doc.root, "capabilities");
    if capabilities >= 0 {
        config.capabilities_explicit = true;
        config.capabilities_mark = config_mark(doc, capabilities);
        if !capability_directive_supported() {
            return compile_error(result, doc, capabilities, "capabilities directive is supported only on Linux");
        }
        if !is_sequence(doc, capabilities) {
            return compile_error(result, doc, capabilities, "capabilities requires a sequence of supported names");
        }
        var edge = doc.nodes[capabilities].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if !is_string(doc, item) {
                return compile_error(result, doc, item, "capability names must be strings");
            }
            let name = yaml_text(doc, item);
            if name == "CAP_NET_BIND_SERVICE" || name == "cap_net_bind_service" {
                config.retain_bind_service = true;
            } else {
                return compile_error(result, doc, item,
                    "unsupported capability name; supported name is CAP_NET_BIND_SERVICE");
            }
            edge = doc.edges[edge].next;
        }
    }
    return true;
}

fn read_settings(
    doc: YamlDocument&,
    id: i64,
    scope: DirectiveScope,
    settings: Settings&,
    result: ConfigResult&,
) -> bool {
    if !is_mapping(doc, id) {
        return compile_error(result, doc, id, "scope must be a mapping");
    }
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let key = doc.edges[edge].key;
        if !directive_allowed(yaml_text(doc, key), scope, doc.nodes[doc.edges[edge].value].kind) {
            return compile_error(result, doc, key, "unknown, wrong-scope or wrong-shape directive");
        }
        edge = doc.edges[edge].next;
    }
    let listing = member(doc, id, "file.dirlisting");
    if listing >= 0 {
        if !is_scalar(doc, listing) {
            return compile_error(result, doc, listing, "file.dirlisting requires ON or OFF");
        }
        let value = yaml_text(doc, listing);
        if value != "ON" && value != "OFF" {
            return compile_error(result, doc, listing, "file.dirlisting requires ON or OFF");
        }
        settings.listing = if value == "ON" {
            silly::DirectoryPolicy.List
        } else {
            silly::DirectoryPolicy.Reject
        };
    }
    let handler = member(doc, id, "file.custom-handler");
    if !read_extensions(doc, handler, settings) {
        return compile_error(result, doc, handler, "invalid file.custom-handler declaration");
    }
    return true;
}

fn compile_action(doc: YamlDocument&, id: i64, parent: Settings&, config: Config&, result: ConfigResult&) -> bool {
    var settings = inherit_settings(parent);
    if !read_settings(doc, id, DirectiveScope.Path, settings, result) {
        return false;
    }
    if !read_header_rules(doc, id, config, result) {
        return false;
    }
    var action = ActionConfig {
        mark: config_mark(doc, member(doc, id, "file.dir")),
        directory_policy: settings.listing,
    };
    let root = member(doc, id, "file.dir");
    if !read_resource(doc, root, action.root_path) {
        return compile_error(result, doc, id, "path requires nonempty file.dir");
    }
    if config.actions.len >= CONFIG_ACTIONS_MAX || !retain_extensions(config, action, settings) {
        return compile_error(result, doc, id, "compiled action or extension budget exceeded");
    }
    config.actions.push(action);
    return true;
}

fn compile_path(doc: YamlDocument&, key: i64, id: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
    var path = PathConfig {
        mark: config_mark(doc, key),
        action_start: config.actions.len,
        header_start: config.header_rewrites.len,
    };
    if !copy_bounded(path.prefix, yaml_text(doc, key), path.prefix.cap) || path.prefix[0] != '/' {
        return compile_error(result, doc, key, "invalid path prefix");
    }
    if config.paths.len >= CONFIG_PATHS_MAX {
        return compile_error(result, doc, key, "compiled path budget exceeded");
    }
    if doc.nodes[id].kind == YamlKind.Sequence {
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            if config.actions.len - path.action_start >= 64 {
                return compile_error(result, doc, id, "path action chain budget exceeded");
            }
            if !compile_action(doc, doc.edges[edge].value, settings, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
    } else if !compile_action(doc, id, settings, config, result) {
        return false;
    }
    path.action_count = config.actions.len - path.action_start;
    path.header_count = config.header_rewrites.len - path.header_start;
    if path.action_count == 0 {
        return compile_error(result, doc, id, "path requires at least one action");
    }
    config.paths.push(path);
    return true;
}

fn compile_host(doc: YamlDocument&, key: i64, id: i64, global: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
    var settings = inherit_settings(global);
    if !read_settings(doc, id, DirectiveScope.Host, settings, result) {
        return false;
    }
    var host = HostConfig {
        mark: config_mark(doc, key),
        path_start: config.paths.len,
        header_start: config.header_rewrites.len,
    };
    if !read_header_rules(doc, id, config, result) {
        return false;
    }
    let listen = member(doc, id, "listen");
    if listen < 0 && !global.has_listener {
        return compile_error(result, doc, id, "host requires a compatible listener");
    }
    if !copy_bounded(host.name, yaml_text(doc, key), HOST_BYTES_MAX) || config.hosts.len >= 8 {
        return compile_error(result, doc, key, "invalid host or host budget exceeded");
    }
    if listen >= 0 {
        if !merge_listener(doc, listen, config, host, result) {
            return false;
        }
    } else {
        host.ocsp = config.ocsp;
        host.tls_chain_path = config.tls_chain_path;
        host.tls_key_path = config.tls_key_path;
    }
    let paths = member(doc, id, "paths");
    if !is_mapping(doc, paths) || doc.nodes[paths].first < 0 {
        return compile_error(result, doc, id, "host requires nonempty paths");
    }
    host.header_count = config.header_rewrites.len - host.header_start;
    var edge = doc.nodes[paths].first;
    while edge >= 0 {
        if !compile_path(doc, doc.edges[edge].key, doc.edges[edge].value, settings, config, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    host.path_count = config.paths.len - host.path_start;
    config.hosts.push(host);
    return true;
}

fn compile_config(doc: YamlDocument&, config: Config&) -> ConfigResult {
    clear_config(config);
    let result = compile_candidate(doc, config);
    if !result.ok {
        clear_config(config);
    }
    return result;
}

fn clear_config(config: Config&) {
    config.acme = AcmeConfig {
    };
    config.listen_kind = ListenKind.Tcp;
    config.unix_path.clear();
    config.unix_owner.clear();
    config.unix_group.clear();
    config.unix_permission = -1;
    config.unix_path_mark = ConfigMark {
    };
    config.unix_owner_mark = ConfigMark {
    };
    config.unix_group_mark = ConfigMark {
    };
    config.unix_permission_mark = ConfigMark {
    };
    config.address.clear();
    config.has_listener = false;
    config.has_address = false;
    config.listen_mark = ConfigMark {
    };
    config.port = 0;
    config.max_connections = default_connections_max();
    config.max_connections_mark = ConfigMark {
    };
    config.sources.clear();
    config.hosts.clear();
    config.paths.clear();
    config.actions.clear();
    config.header_rewrites.clear();
    config.header_names.clear();
    config.header_bytes.clear();
    config.global_header_start = 0;
    config.global_header_count = 0;
    config.extensions.clear();
    config.materialized_rules = 0;
    config.tls_enabled = false;
    config.tickets = TicketSettings {
    };
    config.ocsp_updaters = 10;
    config.ocsp = OcspSettings {
    };
    config.max_tickets = 4;
    config.tls_mark = ConfigMark {
    };
    config.tls_chain_path.clear();
    config.tls_key_path.clear();
    config.error_log.clear();
    config.pid_path.clear();
    config.pid_mark = ConfigMark {
    };
    config.crash_path.clear();
    config.crash_mark = ConfigMark {
    };
    config.crash_wait = false;
    config.crash_wait_mark = ConfigMark {
    };
    config.user_name.clear();
    config.user_mark = ConfigMark {
    };
    config.capabilities_explicit = false;
    config.retain_bind_service = false;
    config.capabilities_mark = ConfigMark {
    };
    config.response_name.clear();
    config.response_name_explicit = false;
    config.response_name_mark = ConfigMark {
    };
    config.response_name_mode = silly::ServerNameMode.On;
    config.response_name_mode_mark = ConfigMark {
    };
    config.emit_missing_proxy_date = true;
    config.emit_missing_proxy_date_mark = ConfigMark {
    };
}

fn compile_candidate(doc: YamlDocument&, config: Config&) -> ConfigResult {
    retain_sources(doc, config);
    var result = ConfigResult {
    };
    var global = Settings {
    };
    if !read_settings(doc, doc.root, DirectiveScope.Global, global, result) {
        return result;
    }
    if !read_header_rules(doc, doc.root, config, result) {
        return result;
    }
    config.global_header_count = config.header_rewrites.len;
    if !read_response_identity(doc, config, result)
        || !read_acme(doc, config.acme, result)
        || !read_process_policy(doc, config, result) || !read_privilege_policy(doc, config, result)
        || !read_ticket_settings(doc, config.tickets, result)
        || !read_ocsp_cap(doc, config, result) {
        return result;
    }
    let listener = member(doc, doc.root, "listen");
    global.has_listener = listener >= 0;
    var global_host = HostConfig {
    };
    if listener >= 0 && !merge_listener(doc, listener, config, global_host, result) {
        return result;
    }
    let max_connections = member(doc, doc.root, "max-connections");
    if max_connections >= 0 {
        config.max_connections_mark = config_mark(doc, max_connections);
        let value = read_max_connections(doc, max_connections);
        if value <= 0 {
            compile_error(result, doc, max_connections,
                "max-connections requires a positive decimal integer within the poll limit");
            return result;
        }
        config.max_connections = value;
    }
    let hosts = member(doc, doc.root, "hosts");
    if !is_mapping(doc, hosts) || doc.nodes[hosts].first < 0 {
        compile_error(result, doc, doc.root, "configuration requires nonempty hosts");
        return result;
    }
    var edge = doc.nodes[hosts].first;
    while edge >= 0 {
        if !compile_host(doc, doc.edges[edge].key, doc.edges[edge].value, global, config, result) {
            return result;
        }
        edge = doc.edges[edge].next;
    }
    result.ok = validate_acme_hosts(doc, hosts, config, result);
    return result;
}
