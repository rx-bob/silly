namespace hpack;

import.table;

fn field_name(fields: HpackFields&, field: HpackField) -> u8[:] {
    return fields.bytes[field.name_offset..field.name_offset + field.name_length];
}

fn field_value(fields: HpackFields&, field: HpackField) -> u8[:] {
    return fields.bytes[field.value_offset..field.value_offset + field.value_length];
}

fn same_bytes(left: u8[:], right: u8[:]) -> bool {
    if left.len != right.len {
        return false;
    }
    var index: i64 = 0;
    while index < left.len {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    return true;
}

fn static_exact_index(name: u8[:], value: u8[:]) -> i64 {
    for index in STATIC_TABLE.len {
        let entry = STATIC_TABLE[index];
        if same_bytes(name, entry.name) && same_bytes(value, entry.value) {
            return index + 1;
        }
    }
    return 0;
}

fn static_name_index(name: u8[:]) -> i64 {
    for index in STATIC_TABLE.len {
        if same_bytes(name, STATIC_TABLE[index].name) {
            return index + 1;
        }
    }
    return 0;
}

fn sensitive_name(name: u8[:]) -> bool {
    return same_bytes(name, "authorization")
        || same_bytes(name, "cookie")
        || same_bytes(name, "set-cookie")
        || same_bytes(name, "proxy-authorization")
        || same_bytes(name, "proxy-authenticate")
        || same_bytes(name, "www-authenticate");
}

fn write_integer(output: u8[..32768]&, value: i64, prefix: i64, high_bits: u8) -> HpackResult {
    if value < 0 || prefix < 1 || prefix > 8 {
        return HpackResult.Invalid;
    }
    let mask = (1 << prefix) - 1;
    if value < mask {
        if output.len >= 32768 {
            return HpackResult.OutputLimit;
        }
        output.push(high_bits | (value as u8));
        return HpackResult.Ok;
    }
    if output.len >= 32768 {
        return HpackResult.OutputLimit;
    }
    output.push(high_bits | (mask as u8));
    var remaining = value - mask;
    while remaining >= 128 {
        if output.len >= 32768 {
            return HpackResult.OutputLimit;
        }
        output.push(((remaining & 127) as u8) | 128);
        remaining >>= 7;
    }
    if output.len >= 32768 {
        return HpackResult.OutputLimit;
    }
    output.push(remaining as u8);
    return HpackResult.Ok;
}

fn write_string(output: u8[..32768]&, value: u8[:]) -> HpackResult {
    let result = write_integer(output, value.len, 7, 0);
    if result != HpackResult.Ok {
        return result;
    }
    if value.len > 32768 - output.len {
        return HpackResult.OutputLimit;
    }
    output.append(value);
    return HpackResult.Ok;
}

fn encode(fields: HpackFields&, output: u8[..32768]&, peer_header_list_limit: i64) -> HpackResult {
    output.clear();
    output.push(32);
    var list_bytes: i64 = 0;
    for field in fields.fields {
        let name = field_name(fields, field);
        let value = field_value(fields, field);
        let field_size = name.len + value.len + 32;
        if peer_header_list_limit >= 0 && field_size > peer_header_list_limit - list_bytes {
            return HpackResult.FieldLimit;
        }
        list_bytes += field_size;
        var exact_index: i64 = 0;
        if !sensitive_name(name) {
            exact_index = static_exact_index(name, value);
        }
        if exact_index > 0 {
            let result = write_integer(output, exact_index, 7, 128);
            if result != HpackResult.Ok {
                return result;
            }
            continue;
        }
        var high_bits: u8 = 0;
        if sensitive_name(name) {
            high_bits = 16;
        }
        let name_index = static_name_index(name);
        let result = write_integer(output, name_index, 4, high_bits);
        if result != HpackResult.Ok {
            return result;
        }
        if name_index == 0 {
            let name_result = write_string(output, name);
            if name_result != HpackResult.Ok {
                return name_result;
            }
        }
        let value_result = write_string(output, value);
        if value_result != HpackResult.Ok {
            return value_result;
        }
    }
    return HpackResult.Ok;
}
