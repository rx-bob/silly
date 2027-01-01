namespace silly;

import .throttle_types;
import src.request.headers.headers;
import src.response.response;

fn is_throttle_ows(byte: u8) -> bool {
    return byte == 32 || byte == 9;
}

fn parse_x_traffic(value: const u8[:]) -> ThrottleRateParse {
    var start: i64 = 0;
    var finish: i64 = value.len;
    while start < finish && is_throttle_ows(value[start]) {
        start += 1;
    }
    while finish > start && is_throttle_ows(value[finish - 1]) {
        finish -= 1;
    }
    if start >= finish {
        return ThrottleRateParse {
        };
    }
    var acc: i64 = 0;
    for index in start..finish {
        let byte = value[index];
        if byte < 48 || byte > 57 {
            return ThrottleRateParse {
            };
        }
        let digit: i64 = byte - 48;
        if acc > (THROTTLE_RATE_MAX - digit) / 10 {
            return ThrottleRateParse {
            };
        }
        acc = acc * 10 + digit;
    }
    if acc <= 0 {
        return ThrottleRateParse {
        };
    }
    return ThrottleRateParse {
        valid: true,
        rate_bps: acc
    };
}

fn extract_and_strip_x_traffic(response: Response&) -> ThrottleHeaderResult {
    let head_count = response_head_count(response);
    var write_index: i64 = 0;
    var stripped: i64 = 0;
    var parsed = ThrottleRateParse {
    };
    for index in head_count {
        let field = response.header_fields[index];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Traffic") {
            stripped += 1;
            if stripped == 1 {
                let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
                parsed = parse_x_traffic(value);
            } else {
                parsed = ThrottleRateParse {
                };
            }
        } else {
            if write_index != index {
                response.header_fields[write_index] = field;
            }
            write_index += 1;
        }
    }
    if stripped > 0 {
        for trailer_index in response.trailer_count {
            response.header_fields[write_index + trailer_index] = response.header_fields[head_count + trailer_index];
        }
        for _ in stripped {
            response.header_fields.pop();
        }
    }
    return ThrottleHeaderResult {
        found: stripped > 0,
        valid: stripped == 1 && parsed.valid,
        rate_bps: if stripped == 1 && parsed.valid {
            parsed.rate_bps
        } else {
            0
        },
        stripped_count: stripped,
    };
}

fn extract_and_mask_x_traffic(response: Response&) -> ThrottleHeaderResult {
    let head_count = response_head_count(response);
    var stripped: i64 = 0;
    var parsed = ThrottleRateParse {
    };
    for index in head_count {
        let field = response.header_fields[index];
        if field.name_bytes == 0 {
            continue;
        }
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Traffic") {
            stripped += 1;
            if stripped == 1 {
                let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
                parsed = parse_x_traffic(value);
            } else {
                parsed = ThrottleRateParse {
                };
            }
            response.header_fields[index].name_bytes = 0;
            response.header_fields[index].value_bytes = 0;
        }
    }
    return ThrottleHeaderResult {
        found: stripped > 0,
        valid: stripped == 1 && parsed.valid,
        rate_bps: if stripped == 1 && parsed.valid {
            parsed.rate_bps
        } else {
            0
        },
        stripped_count: stripped,
    };
}
