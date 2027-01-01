namespace standalone;

import configuration.types;

const CONFIG_ERROR_DOCS_MAX: i64 = 2048;
const CONFIG_ERROR_DOC_BYTES_MAX: i64 = 65536;

struct ErrorDocRuleConfig {
    status: i32 = 0,
    url_start: i64 = 0,
    url_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}
