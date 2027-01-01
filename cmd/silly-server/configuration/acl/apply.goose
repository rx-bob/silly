namespace standalone;

import silly from "../../../..";

import config;
import configuration.dos_detector.apply;
import configuration.types;

fn apply_acl_trusted_proxies(scope: silly::Router<Route>&, config: Config&, start: i64,
    count: i64, declared: bool, mark: ConfigMark) -> ConfigMark {
        if !declared {
            return ConfigMark {
            };
        }
        if count == 0 {
            scope.acl_clear_trusted_proxies();
        } else {
            var cidrs: const u8[:][..] = [..count];
            for index in count {
                let entry = config.acl_trusted_proxies[start + index];
                cidrs.push(config.acl_bytes[entry.cidr_start..entry.cidr_start + entry.cidr_bytes]);
            }
            scope.acl_trusted_proxies(cidrs[..]);
        }
        if scope.issue.error != silly::RouteError.None {
            return mark;
        }
        return ConfigMark {
        };
    }

fn apply_acl_rule_predicates(config: Config&, rule: AclRuleConfig,
    predicates: silly::AclPredicateSpec[..]&, cidr_pool: const u8[:][..]&) {
        for index in rule.predicate_count {
            let pred = config.acl_predicates[rule.predicate_start + index];
            let name = config.acl_bytes[pred.name_start..pred.name_start + pred.name_bytes];
            let val = config.acl_bytes[pred.value_start..pred.value_start + pred.value_bytes];
            if pred.kind == silly::AclPredicateKind.Addr {
                let cidr_start = cidr_pool.len;
                var pos: i64 = 0;
                while pos <= val.len {
                    var end = pos;
                    while end < val.len && val[end] != 44 {
                        end = end + 1;
                    }
                    if end > pos && cidr_pool.len < cidr_pool.cap {
                        cidr_pool.push(val[pos..end]);
                    }
                    pos = end + 1;
                }
                predicates.push(silly::AclPredicateSpec {
                    kind: pred.kind,
                    match_mode: pred.match_mode,
                    addr_source: pred.addr_source,
                    negated: pred.negated,
                    ignore_case: pred.ignore_case,
                    name: name,
                    value: val,
                    cidrs: cidr_pool[cidr_start..cidr_pool.len],
                });
            } else {
                predicates.push(silly::AclPredicateSpec {
                    kind: pred.kind,
                    match_mode: pred.match_mode,
                    addr_source: pred.addr_source,
                    negated: pred.negated,
                    ignore_case: pred.ignore_case,
                    name: name,
                    value: val,
                });
            }
        }
    }

fn apply_acl_rules(scope: silly::Router<Route>&, config: Config&, start: i64, count: i64) -> ConfigMark {
    for offset in count {
        let rule = config.acl_rules[start + offset];
        var predicates: silly::AclPredicateSpec[..] = [..rule.predicate_count];
        var cidr_pool: const u8[:][..] = [..256];
        apply_acl_rule_predicates(config, rule, predicates, cidr_pool);
        if rule.action == silly::AclAction.Use {
            scope.acl_use(predicates[..], rule.use_action_id);
        } else if rule.action == silly::AclAction.BasicAuth {
            let ba_rule = config.basic_auth_configs[rule.use_action_id];
            let realm = config.basic_auth_bytes[ba_rule.realm_start..ba_rule.realm_start + ba_rule.realm_bytes];
            let file_bytes = config.basic_auth_bytes[
                ba_rule.file_bytes_start..ba_rule.file_bytes_start + ba_rule.file_bytes_len
            ];
            let parsed = silly::parse_htpasswd_bytes(file_bytes);
            let auth_off = silly::basic_auth_pack(scope.bytes, parsed, realm);
            scope.acl_rule(silly::AclRuleSpec {
                action: silly::AclAction.BasicAuth,
                handler_id: auth_off,
                predicates: predicates[..],
            });
        } else if rule.action == silly::AclAction.DosDetector {
            apply_acl_dos_detector_rule(scope, config, rule.use_action_id, predicates[..]);
        } else {
            var headers: silly::AclHeaderSpec[..] = [..rule.header_count];
            for h_idx in rule.header_count {
                let hdr = config.acl_headers[rule.header_start + h_idx];
                headers.push(silly::AclHeaderSpec {
                    name: config.acl_bytes[hdr.name_start..hdr.name_start + hdr.name_bytes],
                    value: config.acl_bytes[hdr.value_start..hdr.value_start + hdr.value_bytes],
                });
            }
            scope.acl_rule(silly::AclRuleSpec {
                action: rule.action,
                status: rule.status,
                location: config.acl_bytes[rule.location_start..rule.location_start + rule.location_bytes],
                body: config.acl_bytes[rule.body_start..rule.body_start + rule.body_bytes],
                headers: headers[..],
                predicates: predicates[..],
            });
        }
        if scope.issue.error != silly::RouteError.None {
            return rule.mark;
        }
    }
    return ConfigMark {
    };
}
