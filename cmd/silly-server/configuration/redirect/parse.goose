namespace standalone;

import silly from "../../../..";

import config;
import configuration.types;
import yaml.nodes;

fn clear_redirect_config(config: Config&) {
    config.max_reprocesses = silly::DEFAULT_MAX_REPROCESSES;
    config.max_reprocesses_mark = ConfigMark {
    };
    config.redirect_actions = 0;
    config.redirect_urls.clear();
}

fn read_max_reprocesses(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let node = member(doc, doc.root, "max-reprocesses");
    if node < 0 {
        return true;
    }
    config.max_reprocesses_mark = config_mark(doc, node);
    let value = read_bounded_decimal(doc, node, silly::MAX_REPROCESSES_CAP);
    if value < 0 || !silly::valid_max_reprocesses(value) {
        return compile_error(result, doc, node, "max-reprocesses requires an integer in 0..64");
    }
    config.max_reprocesses = value;
    return true;
}

fn parse_redirect_bool_text(text: const u8[:], out: bool&) -> bool {
    if text == "YES" || text == "yes" || text == "Yes" || text == "ON" || text == "on" || text == "On" {
        out = true;
        return true;
    }
    if text == "NO" || text == "no" || text == "No" || text == "OFF" || text == "off" || text == "Off" {
        out = false;
        return true;
    }
    return false;
}

fn parse_redirect_mapping(doc: YamlDocument&, node: i64, url_node: i64&, status: i32&,
    internal: bool&, result: ConfigResult&) -> bool {
        var edge = doc.nodes[node].first;
        while edge >= 0 {
            let key = yaml_text(doc, doc.edges[edge].key);
            let val = doc.edges[edge].value;
            if key == "url" {
                if doc.nodes[val].kind != YamlKind.Scalar {
                    return compile_error(result, doc, val, "redirect url requires a scalar");
                }
                url_node = val;
            } else if key == "status" {
                let parsed_status = read_bounded_decimal(doc, val, 999);
                if parsed_status < 0 || !silly::valid_redirect_status(parsed_status as i32) {
                    return compile_error(result, doc, val, "redirect status must be 301, 302, 303, 307, or 308");
                }
                status = parsed_status as i32;
            } else if key == "internal" {
                if doc.nodes[val].kind != YamlKind.Scalar
                    || !parse_redirect_bool_text(yaml_text(doc, val), internal) {
                        return compile_error(result, doc, val, "redirect internal requires YES, NO, ON, or OFF");
                }
            } else {
                return compile_error(result, doc, doc.edges[edge].key, "unknown redirect mapping key");
            }
            edge = doc.edges[edge].next;
        }
        if url_node < 0 {
            return compile_error(result, doc, node, "redirect mapping requires url");
        }
        return true;
    }

fn compile_redirect_action(doc: YamlDocument&, path_node: i64, redirect_node: i64,
    config: Config&, result: ConfigResult&) -> bool {
        if member(doc, path_node, "file.dir") >= 0 || member(doc, path_node, "proxy.reverse.url") >= 0
            || member(doc, path_node, "status") >= 0 || member(doc, path_node, "prometheus") >= 0 {
                return compile_error(result, doc, redirect_node, "redirect cannot be combined with another action");
        }
        var url_node: i64 = -1;
        var status: i32 = 302;
        var internal = false;
        if doc.nodes[redirect_node].kind == YamlKind.Scalar {
            url_node = redirect_node;
        } else if doc.nodes[redirect_node].kind == YamlKind.Mapping {
            if !parse_redirect_mapping(doc, redirect_node, url_node, status, internal, result) {
                return false;
            }
        } else {
            return compile_error(result, doc, redirect_node, "redirect requires a URL scalar or mapping");
        }
        let url = yaml_text(doc, url_node);
        if !silly::parse_redirect_url(url).valid {
            return compile_error(result, doc, url_node, "invalid redirect URL");
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, redirect_node, "compiled action budget exceeded");
        }
        let url_start = config.redirect_urls.len;
        config.redirect_urls.append(url);
        config.actions.push(ActionConfig {
            mark: config_mark(doc, redirect_node),
            kind: ActionKind.Redirect,
            redirect_url_start: url_start,
            redirect_url_bytes: url.len,
            redirect_status: status,
            redirect_internal: internal,
            ..
        });
        config.redirect_actions += 1;
        return true;
    }
