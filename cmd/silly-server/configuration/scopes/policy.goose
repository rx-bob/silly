namespace standalone;

import silly from "../../../..";

import config;
import configuration.acl.parse;
import configuration.basic_auth.parse;
import configuration.dos_detector.parse;
import configuration.reproxy.parse;
import configuration.resolver.parse;
import configuration.throttle_response.parse;
import configuration.types;
import directives;
import yaml.reader;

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
        if silly::header_name_equal(value, "ON") {
            config.response_name_mode = silly::ServerNameMode.On;
        } else if silly::header_name_equal(value, "OFF") {
            config.response_name_mode = silly::ServerNameMode.Off;
        } else if silly::header_name_equal(value, "PRESERVE") {
            config.response_name_mode = silly::ServerNameMode.Preserve;
        } else {
            return compile_error(result, doc, mode, "send-server-name requires ON, OFF or PRESERVE");
        }
    }
    let missing_date = member(doc, doc.root, "proxy.emit-missing-date-header");
    if missing_date >= 0 {
        config.emit_missing_proxy_date_mark = config_mark(doc, missing_date);
        if !read_on_off_flag(doc, doc.root, "proxy.emit-missing-date-header",
            "proxy.emit-missing-date-header requires ON or OFF", result,
            config.emit_missing_proxy_date) {
                return false;
            }
    }
    return read_on_off_flag(doc, doc.root, "duration-stats",
        "duration-stats requires ON or OFF", result, config.duration_stats)
        && read_on_off_flag(doc, doc.root, "proxy.emit-via-header",
        "proxy.emit-via-header requires ON or OFF", result, config.emit_via_header)
        && read_on_off_flag(doc, doc.root, "proxy.emit-x-forwarded-headers",
        "proxy.emit-x-forwarded-headers requires ON or OFF", result,
        config.emit_x_forwarded_headers)
        && read_on_off_flag(doc, doc.root, "proxy.preserve-x-forwarded-proto",
        "proxy.preserve-x-forwarded-proto requires ON or OFF", result,
        config.preserve_x_forwarded_proto);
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
                return compile_error(result, doc, handler,
                    "crash-handler requires a nonempty executable path without NUL");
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

fn clear_policy_extras(config: Config&) {
    clear_reproxy_config(config);
    clear_acl_config(config);
    clear_basic_auth_config(config);
    clear_dos_detector_config(config);
    clear_throttle_response_config(config);
    clear_resolver_config(config);
}

fn read_global_policy_extras(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    return read_global_reproxy(doc, config, result)
        && read_global_acl(doc, config, result)
        && read_global_basic_auth(doc, config, result)
        && read_global_dos_detector(doc, config, result)
        && read_global_throttle_response(doc, config, result)
        && read_resolver_config(doc, config, result);
}

fn read_host_policy_extras(doc: YamlDocument&, id: i64, config: Config&, host: HostConfig&,
    result: ConfigResult&) -> bool {
        return read_host_reproxy(doc, id, host, result)
            && read_host_acl(doc, id, config, host, result)
            && read_host_basic_auth(doc, id, config, host, result)
            && read_host_dos_detector(doc, id, config, host, result)
            && read_host_throttle_response(doc, id, config, host, result);
    }

fn read_path_policy_extras(doc: YamlDocument&, id: i64, config: Config&, path: PathConfig&,
    result: ConfigResult&) -> bool {
        return read_path_reproxy(doc, id, path, result)
            && read_path_acl(doc, id, config, path, result)
            && read_path_basic_auth(doc, id, config, path, result)
            && read_path_dos_detector(doc, id, config, path, result)
            && read_path_throttle_response(doc, id, config, path, result);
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
