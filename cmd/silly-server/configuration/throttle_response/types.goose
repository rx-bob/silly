namespace standalone;

import configuration.types;

const CONFIG_THROTTLE_RESPONSE_RULES_MAX: i64 = 1024;

struct ThrottleResponseRuleConfig {
    enabled: bool = false,
    mark: ConfigMark = ConfigMark {
    },
}
