namespace standalone;

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn read_permission(doc: YamlDocument&, id: i64) -> i32 {
    if !is_scalar(doc, id) {
        return -1;
    }
    let bytes = yaml_text(doc, id);
    if bytes.len == 0 {
        return -1;
    }
    var mode: i32 = 0;
    for byte in bytes {
        if byte < '0' || byte > '7' {
            return -1;
        }
        mode = mode * 8 + (byte - '0');
        if mode > PERMISSION_BITS_MAX {
            return -1;
        }
    }
    return mode;
}

fn read_unix_listener(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    if !allowed_members(doc, id, ["type", "port", "owner", "group", "permission", "ssl", "proxy-protocol"]) {
        return compile_error(result, doc, id, "unknown Unix listen setting");
    }
    let path = member(doc, id, "port");
    if path < 0 {
        return compile_error(result, doc, id, "Unix listen requires a filesystem socket path in port");
    }
    if !is_string(doc, path)
        || !copy_bounded(config.unix_path, yaml_text(doc, path), silly_transport::silly_unix_path_limit()) {
        return compile_error(result, doc, path, "Unix listen.port requires a nonempty path within the platform limit");
    }
    let name = config.unix_path[config_dir(config.unix_path).len..];
    if name.len == 0 || name == "." || name == ".." {
        return compile_error(result, doc, path, "Unix listen.port requires a socket filename");
    }
    config.unix_path_mark = config_mark(doc, path);
    let owner = member(doc, id, "owner");
    if owner >= 0 {
        if !is_string(doc, owner) || !copy_bounded(config.unix_owner, yaml_text(doc, owner), ACCOUNT_NAME_BYTES_MAX) {
            return compile_error(result, doc, owner, "Unix listen.owner requires a nonempty account name");
        }
        config.unix_owner_mark = config_mark(doc, owner);
    }
    let group = member(doc, id, "group");
    if group >= 0 {
        if owner < 0 {
            return compile_error(result, doc, group, "Unix listen.group requires an owner");
        }
        if !is_string(doc, group) || !copy_bounded(config.unix_group, yaml_text(doc, group), ACCOUNT_NAME_BYTES_MAX) {
            return compile_error(result, doc, group, "Unix listen.group requires a nonempty group name");
        }
        config.unix_group_mark = config_mark(doc, group);
    }
    let permission = member(doc, id, "permission");
    if permission >= 0 {
        config.unix_permission = read_permission(doc, permission);
        if config.unix_permission < 0 {
            return compile_error(result, doc, permission, "Unix listen.permission requires octal rwx bits");
        }
        config.unix_permission_mark = config_mark(doc, permission);
    }
    return true;
}
