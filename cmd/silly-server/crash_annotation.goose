namespace standalone;

import std;

extern fn silly_crash_read_line(output: u8[:]) -> i64;

extern fn silly_crash_symbolize(image: const u8[:], base: u64, address: u64, output: u8[:]) -> i64;

root struct CrashAnnotationState {
    image: u8[>..] = [],
    base: u64 = 0,
    image_known: bool = false,
}

const CRASH_REPORT_BYTE_MAX: i64 = 24576;
const CRASH_REPORT_LINE_MAX: i64 = 67;
const CRASH_U64_MAX: u64 = 18446744073709551615;

fn crash_line_has(line: u8[:], prefix: const u8[:]) -> bool {
    return line.len >= prefix.len && line[..prefix.len] == prefix;
}

fn crash_hex_digit(byte: u8) -> u64, bool {
    if byte >= '0' && byte <= '9' {
        return byte - '0', true;
    }
    if byte >= 'a' && byte <= 'f' {
        return byte - 'a' + 10, true;
    }
    if byte >= 'A' && byte <= 'F' {
        return byte - 'A' + 10, true;
    }
    return 0, false;
}

fn crash_hex_value(input: u8[:]) -> u64, bool {
    var start = 0;
    if input.len >= 2 && input[0] == '0' && (input[1] == 'x' || input[1] == 'X') {
        start = 2;
    }
    if start == input.len {
        return 0, false;
    }
    var value: u64 = 0;
    for index in start..input.len {
        let digit, valid = crash_hex_digit(input[index]);
        if !valid || value > (CRASH_U64_MAX - digit) / 16 {
            return 0, false;
        }
        value = value * 16 + digit;
    }
    return value, true;
}

fn crash_image_line(line: u8[:], state: CrashAnnotationState&) -> bool {
    if !crash_line_has(line, "image ") {
        return false;
    }
    state.image.clear();
    state.base = 0;
    state.image_known = false;
    var separator = 6;
    while separator < line.len && line[separator] != ' ' {
        separator += 1;
    }
    if separator >= line.len - 1 {
        return false;
    }
    let base, valid = crash_hex_value(line[6..separator]);
    if !valid {
        return false;
    }
    let path = line[separator + 1..line.len - 1];
    if path == "-" {
        return true;
    }
    state.image.append(path);
    state.base = base;
    state.image_known = state.image.len > 0;
    return state.image_known;
}

fn crash_frame_line(line: u8[:], state: CrashAnnotationState&) {
    if !crash_line_has(line, "frame ") {
        write_stderr(line);
        return;
    }
    var separator = 6;
    while separator < line.len && line[separator] != ' ' {
        separator += 1;
    }
    if separator + 1 >= line.len {
        write_stderr(line);
        return;
    }
    let address = line[separator + 1..line.len - 1];
    let value, valid = crash_hex_value(address);
    if !valid || !state.image_known {
        write_stderr(line);
        return;
    }
    var output: u8[1024] = [0; 1024];
    let length = silly_crash_symbolize(state.image, state.base, value, output);
    write_stderr(line);
    if length > 0 {
        write_stderr(output[..length]);
    }
}

fn annotate_crash_report() -> bool {
    var input: u8[4096] = [0; 4096];
    var state = CrashAnnotationState {
    };
    var total_bytes: i64 = 0;
    var total_lines: i64 = 0;
    while true {
        let length = silly_crash_read_line(input);
        if length == 0 {
            if total_lines != 0 {
                write_stderr("crash reporter: incomplete record\n");
                return false;
            }
            return true;
        }
        if length < 0 {
            return false;
        }
        if total_lines >= CRASH_REPORT_LINE_MAX || total_bytes > CRASH_REPORT_BYTE_MAX - length {
            return false;
        }
        total_lines += 1;
        total_bytes += length;
        let line = input[..length];
        if crash_line_has(line, "image ") {
            if !crash_image_line(line, state) {
                write_stderr("crash reporter: invalid image metadata; preserving raw addresses\n");
            }
        } else {
            if line == "end crash report\n" {
                write_stderr(line);
                return true;
            }
            if crash_line_has(line, "fatal signal ") || crash_line_has(line, "trace truncated") {
                write_stderr(line);
            } else {
                crash_frame_line(line, state);
            }
        }
    }
    return false;
}
