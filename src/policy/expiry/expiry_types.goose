namespace silly;

import src.http.core.http_headers;

const EXPIRY_MAX_I64: i64 = 9223372036854775807;

enum ExpiryUnit {
    Second,
    Minute,
    Hour,
    Day,
    Month,
    Year,
}

struct ExpiryPolicy {
    enabled: bool = false,
    max_age_seconds: i64 = 0,
    header_value: u8[..32] = [],
}

fn expiry_unit_multiplier(unit: ExpiryUnit) -> i64 {
    return match unit {
        Second => 1,
        Minute => 60,
        Hour => 3600,
        Day => 86400,
        Month => 2592000,
        Year => 31536000,
    };
}

fn format_max_age(out: u8[..32]&, seconds: i64) -> bool {
    out = [];
    if seconds < 0 {
        return false;
    }
    let prefix: const u8[:] = "max-age=";
    for i in prefix.len {
        out.push(prefix[i]);
    }
    if seconds == 0 {
        out.push('0');
        return true;
    }
    var digits: u8[..20] = [];
    var rem = seconds;
    while rem > 0 {
        digits.push('0' + ((rem % 10) as u8));
        rem = rem / 10;
    }
    var idx = digits.len - 1;
    while idx >= 0 {
        out.push(digits[idx]);
        idx -= 1;
    }
    return true;
}

fn expiry_off() -> ExpiryPolicy {
    return ExpiryPolicy {
    };
}

fn expiry_seconds(seconds: i64) -> ExpiryPolicy, bool {
    var policy = ExpiryPolicy {
        enabled: true,
        max_age_seconds: seconds,
    };
    if !format_max_age(policy.header_value, seconds) {
        return ExpiryPolicy {
        }, false;
    }
    return policy, true;
}

fn expiry_duration(value: i64, unit: ExpiryUnit) -> ExpiryPolicy, bool {
    let mult = expiry_unit_multiplier(unit);
    if value < 0 || value > EXPIRY_MAX_I64 / mult {
        return ExpiryPolicy {
        }, false;
    }
    return expiry_seconds(value * mult);
}

fn parse_expiry_unit(word: const u8[:]) -> ExpiryUnit, bool {
    if header_name_equal(word, "second") || header_name_equal(word, "seconds") {
        return ExpiryUnit.Second, true;
    }
    if header_name_equal(word, "minute") || header_name_equal(word, "minutes") {
        return ExpiryUnit.Minute, true;
    }
    if header_name_equal(word, "hour") || header_name_equal(word, "hours") {
        return ExpiryUnit.Hour, true;
    }
    if header_name_equal(word, "day") || header_name_equal(word, "days") {
        return ExpiryUnit.Day, true;
    }
    if header_name_equal(word, "month") || header_name_equal(word, "months") {
        return ExpiryUnit.Month, true;
    }
    if header_name_equal(word, "year") || header_name_equal(word, "years") {
        return ExpiryUnit.Year, true;
    }
    return ExpiryUnit.Second, false;
}

fn parse_expiry_spec(input: u8[:]) -> ExpiryPolicy, bool {
    if input.len == 0 {
        return ExpiryPolicy {
        }, false;
    }
    for i in input.len {
        let ch = input[i];
        if (ch < 32 && ch != '\t') || ch == 127 {
            return ExpiryPolicy {
            }, false;
        }
    }
    let trimmed = trim_http_space(input);
    if trimmed.len == 0 {
        return ExpiryPolicy {
        }, false;
    }
    if header_name_equal(trimmed, "OFF") {
        return expiry_off(), true;
    }
    var pos: i64 = 0;
    var num: i64 = 0;
    while pos < trimmed.len && trimmed[pos] >= '0' && trimmed[pos] <= '9' {
        let digit = (trimmed[pos] - '0') as i64;
        if num > (EXPIRY_MAX_I64 - digit) / 10 {
            return ExpiryPolicy {
            }, false;
        }
        num = num * 10 + digit;
        pos += 1;
    }
    if pos == 0 {
        return ExpiryPolicy {
        }, false;
    }
    let sep_start = pos;
    while pos < trimmed.len && (trimmed[pos] == ' ' || trimmed[pos] == '\t') {
        pos += 1;
    }
    if pos == sep_start || pos >= trimmed.len {
        return ExpiryPolicy {
        }, false;
    }
    let unit, ok = parse_expiry_unit(trimmed[pos..]);
    if !ok {
        return ExpiryPolicy {
        }, false;
    }
    return expiry_duration(num, unit);
}

fn valid_expiry_policy(policy: ExpiryPolicy) -> bool {
    if !policy.enabled {
        return policy.max_age_seconds == 0 && policy.header_value.len == 0;
    }
    if policy.max_age_seconds < 0 {
        return false;
    }
    var expected: u8[..32] = [];
    if !format_max_age(expected, policy.max_age_seconds) {
        return false;
    }
    if expected.len != policy.header_value.len {
        return false;
    }
    for i in expected.len {
        if expected[i] != policy.header_value[i] {
            return false;
        }
    }
    return true;
}
