namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn append_acl_bytes(config: Config&, text: const u8[:], start: i64&, len: i64&) -> bool {
    start = config.acl_bytes.len;
    len = text.len;
    if config.acl_bytes.len + text.len > CONFIG_ACL_BYTES_MAX {
        return false;
    }
    var i: i64 = 0;
    while i < text.len {
        config.acl_bytes.push(text[i]);
        i = i + 1;
    }
    return true;
}

fn acl_text_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        if a[i] != b[i] {
            return false;
        }
        i = i + 1;
    }
    return true;
}

fn acl_parse_bool(doc: YamlDocument&, id: i64, out: bool&) -> bool {
    if !is_scalar(doc, id) {
        return false;
    }
    let text = yaml_text(doc, id);
    if acl_text_eq(text, "true") || acl_text_eq(text, "TRUE") || acl_text_eq(text, "on") || acl_text_eq(text, "ON") {
        out = true;
        return true;
    }
    if acl_text_eq(text, "false") || acl_text_eq(text, "FALSE")
        || acl_text_eq(text, "off") || acl_text_eq(text, "OFF") {
            out = false;
            return true;
    }
    return false;
}

fn acl_is_valid_method(text: const u8[:]) -> bool {
    if text.len == 0 {
        return false;
    }
    var i: i64 = 0;
    while i < text.len {
        let ch = text[i];
        if !((ch >= 'A' && ch <= 'Z') || ch == '-' || ch == '_') {
            return false;
        }
        i = i + 1;
    }
    return true;
}

fn acl_is_valid_header_name(text: const u8[:]) -> bool {
    if text.len == 0 {
        return false;
    }
    var i: i64 = 0;
    while i < text.len {
        let ch = text[i];
        if ch <= 32 || ch >= 127 || ch == ':' {
            return false;
        }
        i = i + 1;
    }
    return true;
}

fn acl_push_predicate(doc: YamlDocument&, node_id: i64, config: Config&, pred: AclPredicateConfig,
    result: ConfigResult&) -> bool {
        if config.acl_predicates.len >= CONFIG_ACL_PREDICATES_MAX {
            return compile_error(result, doc, node_id, "acl predicate budget exceeded");
        }
        config.acl_predicates.push(pred);
        return true;
    }

fn acl_parse_cidr_item(doc: YamlDocument&, node_id: i64, config: Config&, pred_tpl: AclPredicateConfig,
    result: ConfigResult&) -> bool {
        if !is_scalar(doc, node_id) {
            return compile_error(result, doc, node_id, "acl addr cidr must be a scalar");
        }
        let text = yaml_text(doc, node_id);
        var cidr = silly::Ipv4Cidr {
        };
        if !silly::parse_ipv4_cidr(text, cidr) {
            return compile_error(result, doc, node_id, "invalid acl addr cidr");
        }
        var pred = pred_tpl;
        pred.mark = config_mark(doc, node_id);
        if !append_acl_bytes(config, text, pred.value_start, pred.value_bytes) {
            return compile_error(result, doc, node_id, "acl bytes budget exceeded");
        }
        return acl_push_predicate(doc, node_id, config, pred, result);
    }

fn acl_parse_seq_items(doc: YamlDocument&, seq_id: i64, config: Config&,
    pred: AclPredicateConfig&, is_addr: bool, result: ConfigResult&) -> bool {
        var edge = doc.nodes[seq_id].first;
        if edge < 0 {
            return compile_error(result, doc, seq_id, "acl sequence must not be empty");
        }
        pred.value_start = config.acl_bytes.len;
        var count: i64 = 0;
        while edge >= 0 {
            let item_id = doc.edges[edge].value;
            if !is_scalar(doc, item_id) {
                return compile_error(result, doc, item_id, "acl sequence item must be a scalar");
            }
            let text = yaml_text(doc, item_id);
            if is_addr {
                var cidr = silly::Ipv4Cidr {
                };
                if !silly::parse_ipv4_cidr(text, cidr) {
                    return compile_error(result, doc, item_id, "invalid acl addr cidr");
                }
            } else if !acl_is_valid_method(text) {
                return compile_error(result, doc, item_id, "invalid acl method");
            }
            var s: i64 = 0;
            var l: i64 = 0;
            if count > 0 && !append_acl_bytes(config, ",", s, l) {
                return compile_error(result, doc, item_id, "acl bytes budget exceeded");
            }
            if !append_acl_bytes(config, text, s, l) {
                return compile_error(result, doc, item_id, "acl bytes budget exceeded");
            }
            count = count + 1;
            edge = doc.edges[edge].next;
        }
        pred.value_bytes = config.acl_bytes.len - pred.value_start;
        pred.mark = config_mark(doc, seq_id);
        return acl_push_predicate(doc, seq_id, config, pred, result);
    }

fn acl_parse_addr_pred(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    var pred = AclPredicateConfig {
        kind: silly::AclPredicateKind.Addr,
        addr_source: silly::AclAddrSource.Forwarded,
    };
    if is_scalar(doc, node_id) {
        return acl_parse_cidr_item(doc, node_id, config, pred, result);
    }
    if is_sequence(doc, node_id) {
        return acl_parse_seq_items(doc, node_id, config, pred, true, result);
    }
    if !is_mapping(doc, node_id) {
        return compile_error(result, doc, node_id, "acl addr must be a scalar, sequence, or mapping");
    }
    var cidrs_id: i64 = -1;
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let v = doc.edges[edge].value;
        let key = yaml_text(doc, k);
        if acl_text_eq(key, "not") {
            if !acl_parse_bool(doc, v, pred.negated) {
                return compile_error(result, doc, v, "acl addr.not must be a boolean");
            }
        } else if acl_text_eq(key, "forwarded") {
            var fwd = true;
            if !acl_parse_bool(doc, v, fwd) {
                return compile_error(result, doc, v, "acl addr.forwarded must be a boolean");
            }
            pred.addr_source = if fwd {
                silly::AclAddrSource.Forwarded
            } else {
                silly::AclAddrSource.Direct
            };
        } else if acl_text_eq(key, "cidrs") || acl_text_eq(key, "cidr") {
            cidrs_id = v;
        } else {
            return compile_error(result, doc, k, "unknown acl addr key");
        }
        edge = doc.edges[edge].next;
    }
    if cidrs_id < 0 {
        return compile_error(result, doc, node_id, "acl addr mapping requires cidrs");
    }
    if is_scalar(doc, cidrs_id) {
        return acl_parse_cidr_item(doc, cidrs_id, config, pred, result);
    }
    if !is_sequence(doc, cidrs_id) || doc.nodes[cidrs_id].first < 0 {
        return compile_error(result, doc, cidrs_id, "acl addr.cidrs must be a non-empty sequence or scalar");
    }
    return acl_parse_seq_items(doc, cidrs_id, config, pred, true, result);
}

fn acl_parse_path_pred(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    var pred = AclPredicateConfig {
        kind: silly::AclPredicateKind.Path,
        match_mode: silly::AclStringMatch.Exact,
        mark: config_mark(doc, node_id),
    };
    if is_scalar(doc, node_id) {
        let text = yaml_text(doc, node_id);
        if text.len == 0 || text[0] != '/' {
            return compile_error(result, doc, node_id, "acl path must start with '/'");
        }
        if !append_acl_bytes(config, text, pred.value_start, pred.value_bytes) {
            return compile_error(result, doc, node_id, "acl bytes budget exceeded");
        }
        return acl_push_predicate(doc, node_id, config, pred, result);
    }
    if !is_mapping(doc, node_id) {
        return compile_error(result, doc, node_id, "acl path must be a scalar or mapping");
    }
    var val_id: i64 = -1;
    var modes: i64 = 0;
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let v = doc.edges[edge].value;
        let key = yaml_text(doc, k);
        if acl_text_eq(key, "not") {
            if !acl_parse_bool(doc, v, pred.negated) {
                return compile_error(result, doc, v, "acl path.not must be a boolean");
            }
        } else if acl_text_eq(key, "exact") {
            pred.match_mode = silly::AclStringMatch.Exact;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "prefix") {
            pred.match_mode = silly::AclStringMatch.Prefix;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "contains") {
            pred.match_mode = silly::AclStringMatch.Contains;
            val_id = v;
            modes = modes + 1;
        } else {
            return compile_error(result, doc, k, "unknown acl path key");
        }
        edge = doc.edges[edge].next;
    }
    if modes != 1 || val_id < 0 || !is_scalar(doc, val_id) {
        return compile_error(result, doc, node_id, "acl path mapping requires exactly one string matcher");
    }
    let text = yaml_text(doc, val_id);
    if text.len == 0 || (pred.match_mode != silly::AclStringMatch.Contains && text[0] != '/') {
        return compile_error(result, doc, val_id, "acl path must be non-empty and start with '/'");
    }
    if !append_acl_bytes(config, text, pred.value_start, pred.value_bytes) {
        return compile_error(result, doc, val_id, "acl bytes budget exceeded");
    }
    return acl_push_predicate(doc, val_id, config, pred, result);
}

fn acl_parse_method_item(doc: YamlDocument&, node_id: i64, config: Config&, pred_tpl: AclPredicateConfig,
    result: ConfigResult&) -> bool {
        if !is_scalar(doc, node_id) {
            return compile_error(result, doc, node_id, "acl method must be a scalar");
        }
        let text = yaml_text(doc, node_id);
        if !acl_is_valid_method(text) {
            return compile_error(result, doc, node_id, "invalid acl method");
        }
        var pred = pred_tpl;
        pred.mark = config_mark(doc, node_id);
        if !append_acl_bytes(config, text, pred.value_start, pred.value_bytes) {
            return compile_error(result, doc, node_id, "acl bytes budget exceeded");
        }
        return acl_push_predicate(doc, node_id, config, pred, result);
    }

fn acl_parse_method_pred(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    var pred = AclPredicateConfig {
        kind: silly::AclPredicateKind.Method,
    };
    if is_scalar(doc, node_id) {
        return acl_parse_method_item(doc, node_id, config, pred, result);
    }
    if is_sequence(doc, node_id) {
        return acl_parse_seq_items(doc, node_id, config, pred, false, result);
    }
    if !is_mapping(doc, node_id) {
        return compile_error(result, doc, node_id, "acl method must be a scalar, sequence, or mapping");
    }
    var val_id: i64 = -1;
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let v = doc.edges[edge].value;
        let key = yaml_text(doc, k);
        if acl_text_eq(key, "not") {
            if !acl_parse_bool(doc, v, pred.negated) {
                return compile_error(result, doc, v, "acl method.not must be a boolean");
            }
        } else if acl_text_eq(key, "methods") || acl_text_eq(key, "method") {
            val_id = v;
        } else {
            return compile_error(result, doc, k, "unknown acl method key");
        }
        edge = doc.edges[edge].next;
    }
    if val_id < 0 {
        return compile_error(result, doc, node_id, "acl method mapping requires methods");
    }
    if is_scalar(doc, val_id) {
        return acl_parse_method_item(doc, val_id, config, pred, result);
    }
    if !is_sequence(doc, val_id) || doc.nodes[val_id].first < 0 {
        return compile_error(result, doc, val_id, "acl method.methods must be a non-empty sequence or scalar");
    }
    return acl_parse_seq_items(doc, val_id, config, pred, false, result);
}

fn acl_parse_header_pred(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    if !is_mapping(doc, node_id) {
        return compile_error(result, doc, node_id, "acl header must be a mapping");
    }
    var pred = AclPredicateConfig {
        kind: silly::AclPredicateKind.Header,
        mark: config_mark(doc, node_id),
    };
    var name_id: i64 = -1;
    var val_id: i64 = -1;
    var modes: i64 = 0;
    var is_present = false;
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let v = doc.edges[edge].value;
        let key = yaml_text(doc, k);
        if acl_text_eq(key, "name") {
            name_id = v;
        } else if acl_text_eq(key, "not") {
            if !acl_parse_bool(doc, v, pred.negated) {
                return compile_error(result, doc, v, "acl header.not must be a boolean");
            }
        } else if acl_text_eq(key, "ignore_case") {
            if !acl_parse_bool(doc, v, pred.ignore_case) {
                return compile_error(result, doc, v, "acl header.ignore_case must be a boolean");
            }
        } else if acl_text_eq(key, "exact") {
            pred.match_mode = silly::AclStringMatch.Exact;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "prefix") {
            pred.match_mode = silly::AclStringMatch.Prefix;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "contains") {
            pred.match_mode = silly::AclStringMatch.Contains;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "present") {
            if !acl_parse_bool(doc, v, is_present) || !is_present {
                return compile_error(result, doc, v, "acl header.present must be true");
            }
            pred.match_mode = silly::AclStringMatch.Present;
            modes = modes + 1;
        } else {
            return compile_error(result, doc, k, "unknown acl header key");
        }
        edge = doc.edges[edge].next;
    }
    if name_id < 0 || !is_scalar(doc, name_id) || !acl_is_valid_header_name(yaml_text(doc, name_id)) {
        return compile_error(result, doc, node_id, "acl header requires a valid header name");
    }
    if modes != 1 {
        return compile_error(result, doc, node_id, "acl header requires exactly one matcher");
    }
    if !append_acl_bytes(config, yaml_text(doc, name_id), pred.name_start, pred.name_bytes) {
        return compile_error(result, doc, name_id, "acl bytes budget exceeded");
    }
    if !is_present {
        if val_id < 0 || !is_scalar(doc, val_id) {
            return compile_error(result, doc, node_id, "acl header matcher value must be a scalar");
        }
        if !append_acl_bytes(config, yaml_text(doc, val_id), pred.value_start, pred.value_bytes) {
            return compile_error(result, doc, val_id, "acl bytes budget exceeded");
        }
    }
    return acl_push_predicate(doc, node_id, config, pred, result);
}

fn acl_parse_user_agent_pred(doc: YamlDocument&, node_id: i64, config: Config&, result: ConfigResult&) -> bool {
    var pred = AclPredicateConfig {
        kind: silly::AclPredicateKind.Header,
        match_mode: silly::AclStringMatch.Exact,
        mark: config_mark(doc, node_id),
    };
    if !append_acl_bytes(config, "user-agent", pred.name_start, pred.name_bytes) {
        return compile_error(result, doc, node_id, "acl bytes budget exceeded");
    }
    if is_scalar(doc, node_id) {
        let text = yaml_text(doc, node_id);
        if text.len == 0 {
            return compile_error(result, doc, node_id, "acl user_agent must not be empty");
        }
        if !append_acl_bytes(config, text, pred.value_start, pred.value_bytes) {
            return compile_error(result, doc, node_id, "acl bytes budget exceeded");
        }
        return acl_push_predicate(doc, node_id, config, pred, result);
    }
    if !is_mapping(doc, node_id) {
        return compile_error(result, doc, node_id, "acl user_agent must be a scalar or mapping");
    }
    var val_id: i64 = -1;
    var modes: i64 = 0;
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let v = doc.edges[edge].value;
        let key = yaml_text(doc, k);
        if acl_text_eq(key, "not") {
            if !acl_parse_bool(doc, v, pred.negated) {
                return compile_error(result, doc, v, "acl user_agent.not must be a boolean");
            }
        } else if acl_text_eq(key, "ignore_case") {
            if !acl_parse_bool(doc, v, pred.ignore_case) {
                return compile_error(result, doc, v, "acl user_agent.ignore_case must be a boolean");
            }
        } else if acl_text_eq(key, "exact") {
            pred.match_mode = silly::AclStringMatch.Exact;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "prefix") {
            pred.match_mode = silly::AclStringMatch.Prefix;
            val_id = v;
            modes = modes + 1;
        } else if acl_text_eq(key, "contains") {
            pred.match_mode = silly::AclStringMatch.Contains;
            val_id = v;
            modes = modes + 1;
        } else {
            return compile_error(result, doc, k, "unknown acl user_agent key");
        }
        edge = doc.edges[edge].next;
    }
    if modes != 1 || val_id < 0 || !is_scalar(doc, val_id) || yaml_text(doc, val_id).len == 0 {
        return compile_error(result, doc, node_id, "acl user_agent requires one non-empty string matcher");
    }
    if !append_acl_bytes(config, yaml_text(doc, val_id), pred.value_start, pred.value_bytes) {
        return compile_error(result, doc, val_id, "acl bytes budget exceeded");
    }
    return acl_push_predicate(doc, val_id, config, pred, result);
}

fn parse_acl_predicates(doc: YamlDocument&, node_id: i64, config: Config&, rule: AclRuleConfig&,
    result: ConfigResult&) -> bool {
        rule.predicate_start = config.acl_predicates.len;
        var edge = doc.nodes[node_id].first;
        while edge >= 0 {
            let k = doc.edges[edge].key;
            let v = doc.edges[edge].value;
            let key = yaml_text(doc, k);
            if acl_text_eq(key, "addr") {
                if !acl_parse_addr_pred(doc, v, config, result) {
                    return false;
                }
            } else if acl_text_eq(key, "path") {
                if !acl_parse_path_pred(doc, v, config, result) {
                    return false;
                }
            } else if acl_text_eq(key, "method") {
                if !acl_parse_method_pred(doc, v, config, result) {
                    return false;
                }
            } else if acl_text_eq(key, "header") {
                if !acl_parse_header_pred(doc, v, config, result) {
                    return false;
                }
            } else if acl_text_eq(key, "user_agent") {
                if !acl_parse_user_agent_pred(doc, v, config, result) {
                    return false;
                }
            } else if !acl_text_eq(key, "action") && !acl_text_eq(key, "status")
                && !acl_text_eq(key, "location") && !acl_text_eq(key, "headers")
                && !acl_text_eq(key, "body") && !acl_text_eq(key, "use") {
                    return compile_error(result, doc, k, "unknown acl rule key");
            }
            edge = doc.edges[edge].next;
        }
        rule.predicate_count = config.acl_predicates.len - rule.predicate_start;
        return true;
    }
