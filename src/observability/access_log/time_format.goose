namespace silly;

import src.transport.transport;

fn bytes_eq(left: const u8[:], right: const u8[:]) -> bool {
    if left.len != right.len {
        return false;
    }
    var idx: i64 = 0;
    while idx < left.len {
        if left[idx] != right[idx] {
            return false;
        }
        idx = idx + 1;
    }
    return true;
}

fn format_u64_into(value: u64, output: u8[:]) -> i64 {
    var digits: u8[24] = [0; 24];
    var count: i64 = 0;
    var current: u64 = value;
    if current == 0 {
        digits[0] = '0';
        count = 1;
    } else {
        while current > 0 {
            digits[count] = ('0' as u64 + (current % 10)) as u8;
            current = current / 10;
            count = count + 1;
        }
    }
    if count > output.len {
        return -1;
    }
    var idx: i64 = 0;
    while idx < count {
        output[idx] = digits[count - 1 - idx];
        idx = idx + 1;
    }
    return count;
}

fn format_padded_u64_into(value: u64, width: i64, output: u8[:]) -> i64 {
    if width <= 0 || width > output.len {
        return -1;
    }
    var current: u64 = value;
    var idx: i64 = width - 1;
    while idx >= 0 {
        output[idx] = ('0' as u64 + (current % 10)) as u8;
        current = current / 10;
        idx = idx - 1;
    }
    return width;
}

fn format_duration_us_into(duration_us: i64, output: u8[:]) -> i64 {
    if duration_us < 0 {
        return -1;
    }
    let secs: u64 = (duration_us / 1000000) as u64;
    let rem_us: u64 = (duration_us % 1000000) as u64;
    let sec_len: i64 = format_u64_into(secs, output);
    if sec_len < 0 || sec_len + 7 > output.len {
        return -1;
    }
    output[sec_len] = '.';
    let frac_len: i64 = format_padded_u64_into(rem_us, 6, output[sec_len + 1..output.len]);
    if frac_len < 0 {
        return -1;
    }
    return sec_len + 1 + frac_len;
}

fn format_wall_time_into(wall_us: i64, spec: const u8[:], output: u8[:]) -> i64 {
    if wall_us < 0 || spec.len == 0 {
        return -1;
    }
    let sec: i64 = wall_us / 1000000;
    let rem_us: i64 = wall_us % 1000000;

    if bytes_eq(spec, "sec") {
        return format_u64_into(sec as u64, output);
    }
    if bytes_eq(spec, "msec") {
        return format_u64_into((wall_us / 1000) as u64, output);
    }
    if bytes_eq(spec, "usec") {
        return format_u64_into(wall_us as u64, output);
    }
    if bytes_eq(spec, "msec_frac") {
        return format_padded_u64_into((rem_us / 1000) as u64, 3, output);
    }
    if bytes_eq(spec, "usec_frac") {
        return format_padded_u64_into(rem_us as u64, 6, output);
    }
    return silly_transport::access_strftime(sec, spec, output);
}
