namespace standalone;

import silly from "../../../..";

import config;
import configuration.connect.types;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn clear_connect_config(config: Config&) {
    config.connect_actions = 0;
    config.connect_rules.clear();
}

fn read_connect_delay_ms(doc: YamlDocument&, id: i64, key: const u8[:],
    err_msg: const u8[:], out: i64&, result: ConfigResult&) -> bool {
        let node = member(doc, id, key);
        if node < 0 {
            return true;
        }
        let value = read_bounded_decimal(doc, node, CONFIG_CONNECT_DELAY_MAX_MS);
        if value < 0 {
            return compile_error(result, doc, node, err_msg);
        }
        out = value;
        return true;
    }

fn read_connect_happy_eyeballs_policy(doc: YamlDocument&, id: i64,
    settings: Settings&, result: ConfigResult&) -> bool {
        if !read_connect_delay_ms(doc, id, "proxy.happy-eyeballs.connection-attempt-delay",
            "proxy.happy-eyeballs.connection-attempt-delay requires an integer 0..60000 ms",
            settings.connect_attempt_delay_ms, result) {
                return false;
            }
        return read_connect_delay_ms(doc, id, "proxy.happy-eyeballs.name-resolution-delay",
            "proxy.happy-eyeballs.name-resolution-delay requires an integer 0..60000 ms",
            settings.connect_name_resolution_delay_ms, result);
    }

fn check_connect_conflicts(doc: YamlDocument&, id: i64, result: ConfigResult&) -> bool {
    let keys: const u8[:][7] = [
        "file.dir",
        "proxy.reverse.url",
        "fastcgi.connect",
        "fastcgi.spawn",
        "redirect",
        "status",
        "prometheus",
    ];
    for i in 7 {
        let conflict = member(doc, id, keys[i]);
        if conflict >= 0 {
            return compile_error(result, doc, conflict,
                "proxy.connect cannot be combined with another action directive");
        }
    }
    return true;
}

fn compile_connect_action(doc: YamlDocument&, id: i64, path: PathConfig&,
    settings: Settings&, config: Config&, result: ConfigResult&) -> bool {
        let node = member(doc, id, "proxy.connect");
        if path.prefix != "/" {
            return compile_error(result, doc, node, "proxy.connect is only allowed on path '/'");
        }
        if !check_connect_conflicts(doc, id, result) {
            return false;
        }
        if doc.nodes[node].kind != YamlKind.Sequence {
            return compile_error(result, doc, node, "proxy.connect requires a sequence of ACL rules");
        }
        let rule_start = config.connect_rules.len;
        var edge = doc.nodes[node].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if doc.nodes[item].kind != YamlKind.Scalar {
                return compile_error(result, doc, item, "proxy.connect rule must be a scalar string");
            }
            if config.connect_rules.len >= CONFIG_CONNECT_RULES_MAX {
                return compile_error(result, doc, item, "proxy.connect rule limit exceeded");
            }
            var rule = silly::ConnectAclRule {
            };
            if !silly::parse_connect_acl_rule(yaml_text(doc, item), rule) {
                return compile_error(result, doc, item, "invalid proxy.connect ACL rule");
            }
            config.connect_rules.push(rule);
            edge = doc.edges[edge].next;
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, node, "action limit exceeded");
        }
        config.actions.push(ActionConfig {
            mark: config_mark(doc, node),
            tunnel_io_timeout_ms: settings.tunnel_io_timeout_ms,
            kind: ActionKind.Connect,
            connect_rule_start: rule_start,
            connect_rule_count: config.connect_rules.len - rule_start,
            connect_attempt_delay_ms: settings.connect_attempt_delay_ms,
            connect_name_resolution_delay_ms: settings.connect_name_resolution_delay_ms,
        });
        config.connect_actions += 1;
        return true;
    }
