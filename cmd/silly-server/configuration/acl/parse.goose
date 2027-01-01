namespace standalone;

import silly from "../../../..";

import config;
import configuration.acl.predicates;
import configuration.basic_auth.parse;
import configuration.dos_detector.parse;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn clear_acl_config(config: Config&) {
    config.acl_rules.clear();
    config.acl_predicates.clear();
    config.acl_headers.clear();
    config.acl_trusted_proxies.clear();
    config.acl_bytes.clear();
    config.global_acl_start = 0;
    config.acl_use_depth = 0;
    config.global_acl_count = 0;
    config.global_acl_trusted_start = 0;
    config.global_acl_trusted_count = 0;
    config.global_acl_trusted_declared = false;
    config.global_acl_trusted_mark = ConfigMark {
    };
}

fn acl_parse_i64(doc: YamlDocument&, id: i64, out: i64&) -> bool {
    if !is_scalar(doc, id) {
        return false;
    }
    let text = yaml_text(doc, id);
    if text.len == 0 {
        return false;
    }
    var val: i64 = 0;
    var i: i64 = 0;
    while i < text.len {
        let ch = text[i];
        if ch < '0' || ch > '9' {
            return false;
        }
        val = val * 10 + (ch - '0');
        i = i + 1;
    }
    out = val;
    return true;
}

fn acl_has_crlf(text: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < text.len {
        if text[i] == '\r' || text[i] == '\n' {
            return true;
        }
        i = i + 1;
    }
    return false;
}

fn acl_lower_eq(a: const u8[:], b_lower: const u8[:]) -> bool {
    if a.len != b_lower.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        var ch = a[i];
        if ch >= 'A' && ch <= 'Z' {
            ch = ch + 32;
        }
        if ch != b_lower[i] {
            return false;
        }
        i = i + 1;
    }
    return true;
}

fn acl_is_framing_header(name: const u8[:]) -> bool {
    return acl_lower_eq(name, "content-length") || acl_lower_eq(name, "transfer-encoding");
}

fn acl_push_trusted_proxy(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    if !is_scalar(doc, node_id) {
        return compile_error(result, doc, node_id, "acl.trusted-proxies entry must be a scalar CIDR");
    }
    let text = yaml_text(doc, node_id);
    var cidr = silly::Ipv4Cidr {
    };
    if !silly::parse_ipv4_cidr(text, cidr) {
        return compile_error(result, doc, node_id, "invalid cidr in acl.trusted-proxies");
    }
    if config.acl_trusted_proxies.len >= CONFIG_ACL_TRUSTED_PROXIES_MAX {
        return compile_error(result, doc, node_id, "acl.trusted-proxies budget exceeded");
    }
    var entry = AclTrustedProxyConfig {
        mark: config_mark(doc, node_id),
    };
    if !append_acl_bytes(config, text, entry.cidr_start, entry.cidr_bytes) {
        return compile_error(result, doc, node_id, "acl bytes budget exceeded");
    }
    config.acl_trusted_proxies.push(entry);
    return true;
}

fn parse_acl_trusted_proxies(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    if is_scalar(doc, node_id) {
        let text = yaml_text(doc, node_id);
        if acl_text_eq(text, "OFF") {
            return true;
        }
        return acl_push_trusted_proxy(doc, node_id, config, result);
    }
    if !is_sequence(doc, node_id) {
        return compile_error(result, doc, node_id, "acl.trusted-proxies must be a scalar or sequence");
    }
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        if !acl_push_trusted_proxy(doc, doc.edges[edge].value, config, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn acl_parse_response_headers(doc: YamlDocument&, node_id: i64, config: Config&, rule: AclRuleConfig&,
    result: ConfigResult&) -> bool {
        if !is_mapping(doc, node_id) {
            return compile_error(result, doc, node_id, "acl rule headers must be a mapping");
        }
        rule.header_start = config.acl_headers.len;
        var edge = doc.nodes[node_id].first;
        while edge >= 0 {
            let k = doc.edges[edge].key;
            let v = doc.edges[edge].value;
            if !is_scalar(doc, k) || !is_scalar(doc, v) {
                return compile_error(result, doc, k, "acl header name and value must be scalars");
            }
            let name = yaml_text(doc, k);
            let val = yaml_text(doc, v);
            if !acl_is_valid_header_name(name) || acl_has_crlf(name) || acl_has_crlf(val) {
                return compile_error(result, doc, k, "invalid acl response header");
            }
            if acl_is_framing_header(name) {
                return compile_error(result, doc, k, "framing headers are forbidden in acl response headers");
            }
            if config.acl_headers.len >= CONFIG_ACL_HEADERS_MAX {
                return compile_error(result, doc, k, "acl header budget exceeded");
            }
            var hdr = AclHeaderConfig {
                mark: config_mark(doc, k),
            };
            if !append_acl_bytes(config, name, hdr.name_start, hdr.name_bytes)
                || !append_acl_bytes(config, val, hdr.value_start, hdr.value_bytes) {
                    return compile_error(result, doc, k, "acl bytes budget exceeded");
            }
            config.acl_headers.push(hdr);
            edge = doc.edges[edge].next;
        }
        rule.header_count = config.acl_headers.len - rule.header_start;
        return true;
    }

fn acl_validate_redirect(doc: YamlDocument&, node_id: i64, config: Config&, rule: AclRuleConfig&,
    result: ConfigResult&) -> bool {
        let status_id = member(doc, node_id, "status");
        let loc_id = member(doc, node_id, "location");
        let hdrs_id = member(doc, node_id, "headers");
        if loc_id < 0 || !is_scalar(doc, loc_id) {
            return compile_error(result, doc, node_id, "acl redirect requires a scalar location");
        }
        let loc = yaml_text(doc, loc_id);
        if loc.len == 0 || acl_has_crlf(loc) {
            return compile_error(result, doc, loc_id, "invalid acl redirect location");
        }
        if !append_acl_bytes(config, loc, rule.location_start, rule.location_bytes) {
            return compile_error(result, doc, loc_id, "acl bytes budget exceeded");
        }
        rule.status = 302;
        if status_id >= 0 {
            var st: i64 = 0;
            if !acl_parse_i64(doc, status_id, st)
                || (st != 301 && st != 302 && st != 303 && st != 307 && st != 308) {
                    return compile_error(result, doc, status_id, "invalid acl redirect status");
            }
            rule.status = st as i32;
        }
        if member(doc, node_id, "body") >= 0 || member(doc, node_id, "use") >= 0 {
            return compile_error(result, doc, node_id, "acl redirect cannot set body or use");
        }
        if hdrs_id >= 0 && !acl_parse_response_headers(doc, hdrs_id, config, rule, result) {
            return false;
        }
        return true;
    }

fn acl_validate_respond(doc: YamlDocument&, node_id: i64, config: Config&, rule: AclRuleConfig&,
    result: ConfigResult&) -> bool {
        let status_id = member(doc, node_id, "status");
        let hdrs_id = member(doc, node_id, "headers");
        let body_id = member(doc, node_id, "body");
        if status_id < 0 {
            return compile_error(result, doc, node_id, "acl respond requires status");
        }
        var st: i64 = 0;
        if !acl_parse_i64(doc, status_id, st) || st < 200 || st > 599 {
            return compile_error(result, doc, status_id, "acl respond status must be 200..599");
        }
        rule.status = st as i32;
        if member(doc, node_id, "location") >= 0 || member(doc, node_id, "use") >= 0 {
            return compile_error(result, doc, node_id, "acl respond cannot set location or use");
        }
        if hdrs_id >= 0 && !acl_parse_response_headers(doc, hdrs_id, config, rule, result) {
            return false;
        }
        if body_id >= 0 {
            if !is_scalar(doc, body_id) {
                return compile_error(result, doc, body_id, "acl respond body must be a scalar");
            }
            if !append_acl_bytes(config, yaml_text(doc, body_id), rule.body_start, rule.body_bytes) {
                return compile_error(result, doc, body_id, "acl bytes budget exceeded");
            }
        }
        return true;
    }

fn acl_validate_action_fields(doc: YamlDocument&, node_id: i64, config: Config&, rule: AclRuleConfig&,
    result: ConfigResult&) -> bool {
        if rule.action == silly::AclAction.Redirect {
            return acl_validate_redirect(doc, node_id, config, rule, result);
        }
        if rule.action == silly::AclAction.Respond {
            return acl_validate_respond(doc, node_id, config, rule, result);
        }
        let status_id = member(doc, node_id, "status");
        let loc_id = member(doc, node_id, "location");
        let hdrs_id = member(doc, node_id, "headers");
        let body_id = member(doc, node_id, "body");
        let use_id = member(doc, node_id, "use");
        if rule.action == silly::AclAction.Allow || rule.action == silly::AclAction.Deny {
            if status_id >= 0 || loc_id >= 0 || hdrs_id >= 0 || body_id >= 0 || use_id >= 0 {
                return compile_error(result, doc, node_id, "allow/deny acl rules cannot set response fields");
            }
            return true;
        }
        if use_id < 0 || !is_mapping(doc, use_id) || doc.nodes[use_id].first < 0 {
            return compile_error(result, doc, node_id, "acl use requires a non-empty action mapping");
        }
        if config.acl_use_depth > 0 {
            return compile_error(result, doc, use_id, "acl use cannot be nested");
        }
        rule.use_node_id = use_id;
        if status_id >= 0 || loc_id >= 0 || hdrs_id >= 0 || body_id >= 0 {
            return compile_error(result, doc, node_id, "acl use cannot set status, location, headers, or body");
        }
        if member(doc, use_id, "use") >= 0 || member(doc, use_id, "acl") >= 0 {
            return compile_error(result, doc, use_id, "nested acl or use is forbidden inside acl.use");
        }
        let ba_id = member(doc, use_id, "basic-auth");
        if ba_id >= 0 {
            if doc.edges[doc.nodes[use_id].first].next >= 0 {
                return compile_error(result, doc, use_id, "acl.use basic-auth cannot be combined with other actions");
            }
            if !is_mapping(doc, ba_id) {
                return compile_error(result, doc, ba_id, "acl.use basic-auth must be a mapping");
            }
            var ba_rule_id: i64 = -1;
            if !compile_basic_auth_mapping(config, doc, ba_id, result, ba_rule_id) {
                return false;
            }
            rule.action = silly::AclAction.BasicAuth;
            rule.use_action_id = ba_rule_id;
            rule.use_node_id = -1;
        }
        let dd_id = member(doc, use_id, "dos-detector");
        if dd_id >= 0 {
            if doc.edges[doc.nodes[use_id].first].next >= 0 {
                return compile_error(result, doc, use_id, "acl.use dos-detector cannot be combined with other actions");
            }
            if !is_mapping(doc, dd_id) {
                return compile_error(result, doc, dd_id, "acl.use dos-detector must be a mapping");
            }
            var dd_rule_id: i64 = -1;
            if !compile_dos_detector_mapping(config, doc, dd_id, result, dd_rule_id) {
                return false;
            }
            rule.action = silly::AclAction.DosDetector;
            rule.use_action_id = dd_rule_id;
            rule.use_node_id = -1;
        }
        return true;
    }

fn acl_parse_rule(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    if !is_mapping(doc, node_id) {
        return compile_error(result, doc, node_id, "acl rule must be a mapping");
    }
    let action_id = member(doc, node_id, "action");
    if action_id < 0 || !is_scalar(doc, action_id) {
        return compile_error(result, doc, node_id, "acl rule requires scalar action");
    }
    var rule = AclRuleConfig {
        mark: config_mark(doc, node_id),
    };
    let act = yaml_text(doc, action_id);
    if acl_text_eq(act, "allow") {
        rule.action = silly::AclAction.Allow;
    } else if acl_text_eq(act, "deny") {
        rule.action = silly::AclAction.Deny;
    } else if acl_text_eq(act, "redirect") {
        rule.action = silly::AclAction.Redirect;
    } else if acl_text_eq(act, "respond") {
        rule.action = silly::AclAction.Respond;
    } else if acl_text_eq(act, "use") {
        rule.action = silly::AclAction.Use;
    } else {
        return compile_error(result, doc, action_id, "unknown acl action");
    }
    if !acl_validate_action_fields(doc, node_id, config, rule, result) {
        return false;
    }
    if !parse_acl_predicates(doc, node_id, config, rule, result) {
        return false;
    }
    if config.acl_rules.len >= CONFIG_ACL_RULES_MAX {
        return compile_error(result, doc, node_id, "acl rule budget exceeded");
    }
    config.acl_rules.push(rule);
    return true;
}

fn parse_acl_rules(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    if is_mapping(doc, node_id) {
        return acl_parse_rule(doc, node_id, config, result);
    }
    if !is_sequence(doc, node_id) || doc.nodes[node_id].first < 0 {
        return compile_error(result, doc, node_id, "acl must be a rule mapping or non-empty sequence");
    }
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        if !acl_parse_rule(doc, doc.edges[edge].value, config, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn read_global_acl(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    config.global_acl_start = config.acl_rules.len;
    let acl_id = member(doc, doc.root, "acl");
    if acl_id >= 0 && !parse_acl_rules(doc, acl_id, config, result) {
        return false;
    }
    config.global_acl_count = config.acl_rules.len - config.global_acl_start;
    config.global_acl_trusted_start = config.acl_trusted_proxies.len;
    let tp_id = member(doc, doc.root, "acl.trusted-proxies");
    if tp_id >= 0 {
        config.global_acl_trusted_declared = true;
        config.global_acl_trusted_mark = config_mark(doc, tp_id);
        if !parse_acl_trusted_proxies(doc, tp_id, config, result) {
            return false;
        }
    }
    config.global_acl_trusted_count = config.acl_trusted_proxies.len - config.global_acl_trusted_start;
    return true;
}

fn read_host_acl(doc: YamlDocument&, host_id: i64, config: Config&, host: HostConfig&,
    result: ConfigResult&) -> bool {
        host.acl_start = config.acl_rules.len;
        let acl_id = member(doc, host_id, "acl");
        if acl_id >= 0 && !parse_acl_rules(doc, acl_id, config, result) {
            return false;
        }
        host.acl_count = config.acl_rules.len - host.acl_start;
        host.acl_trusted_start = config.acl_trusted_proxies.len;
        let tp_id = member(doc, host_id, "acl.trusted-proxies");
        if tp_id >= 0 {
            host.acl_trusted_declared = true;
            host.acl_trusted_mark = config_mark(doc, tp_id);
            if !parse_acl_trusted_proxies(doc, tp_id, config, result) {
                return false;
            }
        }
        host.acl_trusted_count = config.acl_trusted_proxies.len - host.acl_trusted_start;
        return true;
    }

fn read_path_acl(doc: YamlDocument&, path_id: i64, config: Config&, path: PathConfig&,
    result: ConfigResult&) -> bool {
        path.acl_start = config.acl_rules.len;
        let acl_id = member(doc, path_id, "acl");
        if acl_id >= 0 && !parse_acl_rules(doc, acl_id, config, result) {
            return false;
        }
        path.acl_count = config.acl_rules.len - path.acl_start;
        path.acl_trusted_start = config.acl_trusted_proxies.len;
        let tp_id = member(doc, path_id, "acl.trusted-proxies");
        if tp_id >= 0 {
            path.acl_trusted_declared = true;
            path.acl_trusted_mark = config_mark(doc, tp_id);
            if !parse_acl_trusted_proxies(doc, tp_id, config, result) {
                return false;
            }
        }
        path.acl_trusted_count = config.acl_trusted_proxies.len - path.acl_trusted_start;
        return true;
    }
