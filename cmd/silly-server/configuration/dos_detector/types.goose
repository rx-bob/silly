namespace standalone;

import configuration.types;

const CONFIG_DOS_RULES_MAX: i64 = 64;
const CONFIG_DOS_HEADERS_MAX: i64 = 512;
const CONFIG_DOS_BYTES_MAX: i64 = 65536;

struct DosHeaderConfig {
    name_start: i64 = 0,
    name_len: i64 = 0,
    value_start: i64 = 0,
    value_len: i64 = 0,
}

struct DosDetectorRuleConfig {
    off: bool = false,
    period_ms: i64 = 0,
    threshold: i64 = 0,
    ban_period_ms: i64 = 0,
    cache_size: i64 = 0,
    forwarded: bool = true,
    status_code: u16 = 403,
    retry_after: bool = false,
    header_start: i64 = 0,
    header_count: i64 = 0,
    body_start: i64 = 0,
    body_len: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}
