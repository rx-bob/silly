namespace standalone;

import configuration.types;

const CONFIG_ENV_RULES_MAX: i64 = 2048;
const CONFIG_ENV_BYTES_MAX: i64 = 65536;

struct RequestEnvRuleConfig {
    unset: bool = false,
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    value_start: i64 = 0,
    value_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}
