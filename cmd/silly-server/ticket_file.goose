namespace standalone;

import silly from "../..";
import tls from "../../packages/tls";

import configuration.tickets;
import tls.file_set;

const TICKET_FILE_CAPACITY = 16384;
const TICKET_FILE_RECORD_MAX = 8;
const TICKET_FILE_TIME_MAX = 9223372036854775806;

extern fn silly_ticket_file_read(path: const u8[:], output: u8[:], service: i64) -> i64;

extern fn silly_ticket_file_cleanse(output: u8[:]);

extern fn silly_ticket_file_time() -> i64;

struct TicketFileRecord {
    seen: bool[6] = [false; 6],
    name_start: i64 = 0,
    key_start: i64 = 0,
    key_length: i64 = 0,
    not_before: i64 = -1,
    not_after: i64 = -1,
}

fn ticket_hex_value(byte: u8) -> i64 {
    if byte >= '0' && byte <= '9' {
        return byte - '0';
    }
    if byte >= 'a' && byte <= 'f' {
        return byte - 'a' + 10;
    }
    if byte >= 'A' && byte <= 'F' {
        return byte - 'A' + 10;
    }
    return -1;
}

fn ticket_decode_hex(bytes: u8[:]) -> bool {
    if bytes.len % 2 != 0 {
        return false;
    }
    for index in bytes.len / 2 {
        let high = ticket_hex_value(bytes[index * 2]);
        let low = ticket_hex_value(bytes[index * 2 + 1]);
        if high < 0 || low < 0 {
            return false;
        }
        bytes[index] = (high * 16 + low) as u8;
    }
    return true;
}

fn ticket_file_decimal(bytes: const u8[:]) -> i64 {
    if bytes.len == 0 || bytes.len > 19 {
        return -1;
    }
    var value: i64 = 0;
    for byte in bytes {
        if byte < '0' || byte > '9' {
            return -1;
        }
        let digit = (byte - '0') as i64;
        if value > (TICKET_FILE_TIME_MAX - digit) / 10 {
            return -1;
        }
        value = value * 10 + digit;
    }
    return value;
}

fn ticket_file_field_index(name: const u8[:]) -> i64 {
    let fields = ["name", "cipher", "hash", "key", "not_before", "not_after"];
    for index in fields.len {
        if fields[index] == name {
            return index;
        }
    }
    return -1;
}

fn ticket_file_field(bytes: u8[:], start: i64, end: i64, record: TicketFileRecord&) -> bool {
    let value = bytes[start..end];
    var delimiter = -1;
    for index in value.len {
        if value[index] == ':' {
            delimiter = index;
            break;
        }
    }
    if delimiter < 1 {
        return false;
    }
    let field = ticket_file_field_index(value[..delimiter]);
    if field < 0 || record.seen[field] {
        return false;
    }
    var first = start + delimiter + 1;
    var last = end;
    while first < last && bytes[first] == ' ' {
        first += 1;
    }
    while last > first && bytes[last - 1] == ' ' {
        last -= 1;
    }
    if first == last {
        return false;
    }
    if bytes[first] == '\'' || bytes[first] == '"' {
        if last - first < 2 || bytes[last - 1] != bytes[first] {
            return false;
        }
        first += 1;
        last -= 1;
    }
    record.seen[field] = true;
    return ticket_file_value(bytes, first, last, field, record);
}

fn ticket_file_value(bytes: u8[:], first: i64, last: i64, field: i64, record: TicketFileRecord&) -> bool {
    let value = bytes[first..last];
    if field == 0 {
        record.name_start = first;
        return value.len == 32 && ticket_decode_hex(value);
    }
    if field == 1 {
        return ticket_name_matches(value, "aes-256-cbc");
    }
    if field == 2 {
        return ticket_name_matches(value, "sha256") || ticket_name_matches(value, "sha-256");
    }
    if field == 3 {
        record.key_start = first;
        record.key_length = value.len / 2;
        return (value.len == 128 || value.len == 192) && ticket_decode_hex(value);
    }
    let deadline = ticket_file_decimal(value);
    if deadline < 0 {
        return false;
    }
    if field == 4 {
        record.not_before = deadline;
    } else {
        record.not_after = deadline;
    }
    return true;
}

fn stage_ticket_file_record(bytes: u8[:], record: TicketFileRecord, stage: i64, now: i64) -> i64 {
    for seen in record.seen {
        if !seen {
            return -1;
        }
    }
    if record.not_before > record.not_after {
        return -1;
    }
    let end = record.not_after + 1;
    if silly_tls::silly_tls_ticket_file_set_add(stage, bytes[record.name_start..record.name_start + 16],
        bytes[record.key_start..record.key_start + record.key_length], record.not_before, end) != 1 {
        return -1;
    }
    return if now >= record.not_before && now < end {
        1
    } else {
        0
    };
}

fn parse_ticket_file(bytes: u8[:], stage: i64, now: i64) -> bool {
    var cursor = 0;
    var count = 0;
    var active = false;
    var current = false;
    var record = TicketFileRecord {
    };
    while cursor < bytes.len {
        let start = cursor;
        while cursor < bytes.len && bytes[cursor] != '\n' {
            cursor += 1;
        }
        var end = cursor;
        if cursor < bytes.len {
            cursor += 1;
        }
        if end > start && bytes[end - 1] == '\r' {
            end -= 1;
        }
        if end == start {
            continue;
        }
        if end - start < 3 {
            return false;
        }
        if bytes[start] == '-' && bytes[start + 1] == ' ' {
            if active {
                let staged = stage_ticket_file_record(bytes, record, stage, now);
                if staged < 0 {
                    return false;
                }
                current = current || staged == 1;
            }
            count += 1;
            if count > TICKET_FILE_RECORD_MAX {
                return false;
            }
            record = TicketFileRecord {
            };
            active = true;
        } else if !active || bytes[start] != ' ' || bytes[start + 1] != ' ' {
            return false;
        }
        var field_start = start + 2;
        while field_start < end && bytes[field_start] == ' ' {
            field_start += 1;
        }
        if !ticket_file_field(bytes, field_start, end, record) {
            return false;
        }
    }
    if !active {
        return false;
    }
    let staged = stage_ticket_file_record(bytes, record, stage, now);
    return staged >= 0 && (current || staged == 1);
}

fn load_ticket_file(path: const u8[:], service: i64 = -1) -> i64 {
    var bytes: u8[TICKET_FILE_CAPACITY + 1] = [0; TICKET_FILE_CAPACITY + 1];
    let count = silly_ticket_file_read(path, bytes, service);
    let now = silly_ticket_file_time();
    if count <= 0 || now < 0 {
        silly_ticket_file_cleanse(bytes);
        return 0;
    }
    let stage = silly_tls::silly_tls_ticket_file_set_new();
    let valid = stage != 0 && parse_ticket_file(bytes[..count], stage, now);
    silly_ticket_file_cleanse(bytes);
    if !valid {
        silly_tls::silly_tls_ticket_file_set_free(stage);
        return 0;
    }
    return stage;
}

fn ticket_file_service_uid(user_name: const u8[:]) -> i64 {
    let account = if user_name.len == 0 {
        "nobody"
    } else {
        user_name
    };
    var ids: u64[2] = [0; 2];
    let found = silly_transport::decoded(silly_transport::silly_unix_user(account, ids));
    if found.status != silly_transport::IoStatus.Ready || found.count != 1 || ids[0] > 4294967295 {
        return -1;
    }
    return ids[0] as i64;
}
