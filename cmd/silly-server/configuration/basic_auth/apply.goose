namespace standalone;

import silly from "../../../..";

import config;
import configuration.types;

fn apply_basic_auth_rule(scope: silly::Router<Route>&, config: Config&, rule_id: i64) -> ConfigMark {
    if rule_id < 0 || rule_id >= config.basic_auth_configs.len {
        return ConfigMark {
        };
    }
    let rule = config.basic_auth_configs[rule_id];
    if rule.off {
        scope.basic_auth_off();
        return rule.mark;
    }
    let realm = config.basic_auth_bytes[rule.realm_start..rule.realm_start + rule.realm_bytes];
    let file_bytes = config.basic_auth_bytes[rule.file_bytes_start..rule.file_bytes_start + rule.file_bytes_len];
    scope.basic_auth(realm, file_bytes);
    return rule.mark;
}
