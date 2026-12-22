namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn parse_status_module_bit(name: const u8[:]) -> i64 {
    if name == "main" {
        return silly::STATUS_MAIN;
    }
    if name == "requests" {
        return silly::STATUS_REQUESTS;
    }
    if name == "events" {
        return silly::STATUS_EVENTS;
    }
    if name == "durations" {
        return silly::STATUS_DURATIONS;
    }
    if name == "memory" {
        return silly::STATUS_MEMORY;
    }
    if name == "ssl" {
        return silly::STATUS_SSL;
    }
    return 0;
}

fn parse_status_modules_node(doc: YamlDocument&, node: i64, out_modules: i64&, result: ConfigResult&) -> bool {
    if doc.nodes[node].kind != YamlKind.Sequence || doc.nodes[node].first < 0 {
        return compile_error(result, doc, node, "modules requires a nonempty list of status module names");
    }
    var mask: i64 = 0;
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let item = doc.edges[edge].value;
        if !is_scalar(doc, item) {
            return compile_error(result, doc, item, "status module name must be a scalar");
        }
        let bit = parse_status_module_bit(yaml_text(doc, item));
        if bit == 0 {
            return compile_error(result, doc, item, "unknown status module name");
        }
        mask |= bit;
        edge = doc.edges[edge].next;
    }
    out_modules = mask;
    return true;
}

fn parse_positive_int(text: const u8[:]) -> i64 {
    if text.len == 0 {
        return -1;
    }
    var val: i64 = 0;
    for b in text {
        if b < '0' || b > '9' {
            return -1;
        }
        val = val * 10 + (b - '0');
        if val > 1000000 {
            return -1;
        }
    }
    return val;
}

fn compile_status_mapping_option(doc: YamlDocument&, edge: i64, is_prom: bool,
    action: ActionConfig&, result: ConfigResult&) -> bool {
        let k = yaml_text(doc, doc.edges[edge].key);
        let v = doc.edges[edge].value;
        if k == "modules" {
            return parse_status_modules_node(doc, v, action.status_modules, result);
        }
        if k == "duration-stats" {
            if !is_scalar(doc, v) {
                return compile_error(result, doc, v, "duration-stats requires ON or OFF");
            }
            let txt = yaml_text(doc, v);
            if silly::header_name_equal(txt, "ON") {
                action.status_duration_stats = true;
                return true;
            }
            if silly::header_name_equal(txt, "OFF") {
                action.status_duration_stats = false;
                return true;
            }
            return compile_error(result, doc, v, "duration-stats requires ON or OFF");
        }
        if is_prom && k == "max-hosts" {
            let n = if is_scalar(doc, v) {
                parse_positive_int(yaml_text(doc, v))
            } else {
                -1
            };
            if n < 1 || n > silly::PROMETHEUS_HARD_MAX_HOSTS {
                return compile_error(result, doc, v, "prometheus max-hosts must be between 1 and 64");
            }
            action.prom_max_hosts = n;
            return true;
        }
        if is_prom && k == "max-routes" {
            let n = if is_scalar(doc, v) {
                parse_positive_int(yaml_text(doc, v))
            } else {
                -1
            };
            if n < 1 || n > silly::PROMETHEUS_HARD_MAX_ROUTES {
                return compile_error(result, doc, v, "prometheus max-routes must be between 1 and 128");
            }
            action.prom_max_routes = n;
            return true;
        }
        return compile_error(result, doc, doc.edges[edge].key, "unknown status/prometheus option");
    }

fn compile_status_or_prometheus_action(doc: YamlDocument&, id: i64, node: i64, is_prom: bool,
    config: Config&, result: ConfigResult&) -> bool {
        if member(doc, id, "file.dir") >= 0 || member(doc, id, "proxy.reverse.url") >= 0 {
            return compile_error(result, doc, node,
                "status/prometheus cannot be combined with file.dir or proxy.reverse.url");
        }
        var action = ActionConfig {
            mark: config_mark(doc, node),
            kind: if is_prom {
                ActionKind.Prometheus
            } else {
                ActionKind.Status
            },
            status_modules: silly::STATUS_ALL,
            status_duration_stats: config.duration_stats,
            prom_max_hosts: silly::PROMETHEUS_DEFAULT_MAX_HOSTS,
            prom_max_routes: silly::PROMETHEUS_DEFAULT_MAX_ROUTES,
        };
        if is_scalar(doc, node) {
            let value = yaml_text(doc, node);
            if silly::header_name_equal(value, "OFF") {
                return compile_error(result, doc, node,
                    "status/prometheus action cannot be OFF without another handler");
            }
            if !silly::header_name_equal(value, "ON") {
                return compile_error(result, doc, node, "status/prometheus requires ON, OFF, or a mapping");
            }
        } else if is_mapping(doc, node) {
            var edge = doc.nodes[node].first;
            while edge >= 0 {
                if !compile_status_mapping_option(doc, edge, is_prom, action, result) {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
        } else {
            return compile_error(result, doc, node, "status/prometheus requires ON, OFF, or a mapping");
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, id, "compiled action budget exceeded");
        }
        config.actions.push(action);
        config.status_actions += 1;
        return true;
    }
