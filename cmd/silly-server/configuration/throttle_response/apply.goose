namespace standalone;

import silly from "../../../..";

import config;
import configuration.throttle_response.types;
import configuration.types;

fn apply_throttle_response_rule<R>(
    scope: silly::Router<R>&,
    config: Config&,
    rule_id: i64
) -> ConfigMark {
    if rule_id < 0 || rule_id >= config.throttle_response_configs.len {
        return ConfigMark {
        };
    }
    let rule = config.throttle_response_configs[rule_id];
    scope.throttle_response(rule.enabled);
    if scope.issue.error != silly::RouteError.None {
        return rule.mark;
    }
    return ConfigMark {
    };
}
