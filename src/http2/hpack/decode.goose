namespace hpack;

import.huffman;
import.table;

struct HpackResolvedField {
    valid: bool = false,
    name: const u8[:],
    value: const u8[:],
}

fn static_field(index: i64) -> HpackResolvedField {
    let item = STATIC_TABLE[index - 1];
    return HpackResolvedField {
        valid: true,
        name: item.name,
        value: item.value,
    };
}

fn dynamic_field(decoder: HpackDecoder&, index: i64) -> HpackResolvedField {
    let item = decoder.entries[index];
    return HpackResolvedField {
        valid: true,
        name: decoder.table_bytes[item.name_offset..item.name_offset + item.name_length],
        value: decoder.table_bytes[item.value_offset..item.value_offset + item.value_length],
    };
}

fn lookup_field(decoder: HpackDecoder&, index: i64) -> HpackResolvedField {
    if index <= 0 {
        return HpackResolvedField {
            valid: false,
            name: "",
            value: "",
        };
    }
    if index <= STATIC_TABLE.len {
        return static_field(index);
    }
    let dynamic_index = index - STATIC_TABLE.len - 1;
    if dynamic_index >= decoder.entry_count {
        return HpackResolvedField {
            valid: false,
            name: "",
            value: "",
        };
    }
    return dynamic_field(decoder, dynamic_index);
}

fn decode_integer(input: u8[:], cursor: i64&, prefix: i64) -> i64 {
    if cursor >= input.len || prefix < 1 || prefix > 8 {
        return -1;
    }
    let first = input[cursor];
    cursor += 1;
    let mask = (1 << prefix) - 1;
    let initial = first & mask;
    if initial < mask {
        return initial;
    }
    var result = initial;
    var shift: i64 = 0;
    while cursor < input.len {
        let byte = input[cursor];
        cursor += 1;
        let part = (byte as i64) & 127;
        if shift >= 56 || part > ((9223372036854775807 - result) >> shift) {
            return -1;
        }
        result += part << shift;
        if byte & 128 == 0 {
            return result;
        }
        shift += 7;
    }
    return -1;
}

fn decode_string(input: u8[:], cursor: i64&, output: u8[..16384]&) -> HpackResult {
    if cursor >= input.len {
        return HpackResult.Invalid;
    }
    let huffman = input[cursor] & 128 != 0;
    let byte_length = decode_integer(input, cursor, 7);
    if byte_length < 0 || byte_length > input.len - cursor {
        return HpackResult.Invalid;
    }
    let encoded = input[cursor..cursor + byte_length];
    cursor += byte_length;
    if !huffman {
        if encoded.len > 16384 - output.len {
            return HpackResult.OutputLimit;
        }
        output.append(encoded);
        return HpackResult.Ok;
    }
    var decoded: u8[..16384] = [];
    let result = decode_huffman(encoded, decoded);
    if result != HpackResult.Ok {
        return result;
    }
    if decoded.len > 16384 - output.len {
        return HpackResult.OutputLimit;
    }
    output.append(decoded);
    return HpackResult.Ok;
}

fn clear_dynamic_table(decoder: HpackDecoder&) {
    decoder.entry_count = 0;
    decoder.byte_count = 0;
    decoder.storage_bytes = 0;
    decoder.table_bytes.clear();
    decoder.entries.clear();
}

fn evict_oldest(decoder: HpackDecoder&) {
    if decoder.entry_count <= 0 {
        return;
    }
    let last = decoder.entries[decoder.entry_count - 1];
    decoder.entry_count -= 1;
    decoder.byte_count -= last.size;
    decoder.storage_bytes -= last.name_length + last.value_length;
    decoder.entries.resize(decoder.entry_count, HpackEntry {
        });
    decoder.table_bytes.resize(decoder.storage_bytes, 0);
}

fn resize_dynamic_table(decoder: HpackDecoder&, size: i64) -> HpackResult {
    if size < 0 || size > decoder.allowed_table_limit {
        return HpackResult.TableLimit;
    }
    decoder.table_limit = size;
    while decoder.byte_count > size {
        evict_oldest(decoder);
    }
    return HpackResult.Ok;
}

fn insert_dynamic_field(decoder: HpackDecoder&, name: u8[:], value: u8[:]) -> HpackResult {
    let entry_size = name.len + value.len + 32;
    if entry_size > decoder.table_limit {
        clear_dynamic_table(decoder);
        return HpackResult.Ok;
    }
    while decoder.byte_count + entry_size > decoder.table_limit {
        evict_oldest(decoder);
    }
    if decoder.entry_count == 128
        || decoder.storage_bytes + name.len + value.len > 4096 {
        return HpackResult.TableLimit;
    }
    let string_bytes = name.len + value.len;
    decoder.table_bytes.resize(decoder.storage_bytes + string_bytes, 0);
    decoder.entries.resize(decoder.entry_count + 1, HpackEntry {
        });
    var move = decoder.storage_bytes;
    while move > 0 {
        move -= 1;
        decoder.table_bytes[move + string_bytes] = decoder.table_bytes[move];
    }
    var index = decoder.entry_count;
    while index > 0 {
        index -= 1;
        decoder.entries[index + 1] = decoder.entries[index];
        decoder.entries[index + 1].name_offset += string_bytes;
        decoder.entries[index + 1].value_offset += string_bytes;
    }
    var offset: i64 = 0;
    while offset < name.len {
        decoder.table_bytes[offset] = name[offset];
        offset += 1;
    }
    offset = 0;
    while offset < value.len {
        decoder.table_bytes[name.len + offset] = value[offset];
        offset += 1;
    }
    decoder.entries[0] = HpackEntry {
        name_offset: 0,
        name_length: name.len,
        value_offset: name.len,
        value_length: value.len,
        size: entry_size,
    };
    decoder.entry_count += 1;
    decoder.byte_count += entry_size;
    decoder.storage_bytes += string_bytes;
    return HpackResult.Ok;
}

fn add_field(output: HpackFields&, name: u8[:], value: u8[:]) -> HpackResult {
    if name.len + value.len > 16384 - output.bytes.len {
        return HpackResult.OutputLimit;
    }
    let name_offset = output.bytes.len;
    output.bytes.append(name);
    let value_offset = output.bytes.len;
    output.bytes.append(value);
    output.fields.push(HpackField {
            name_offset: name_offset,
            name_length: name.len,
            value_offset: value_offset,
            value_length: value.len,
        });
    return HpackResult.Ok;
}

fn record_field(output: HpackFields&, name: u8[:], value: u8[:], decoder: HpackDecoder&,
    state: HpackDecodeState&) {
    let field_size = name.len + value.len + 32;
    if state.field_count >= decoder.max_header_count || state.field_count >= 128
        || field_size > decoder.max_header_list_size - state.list_bytes {
        state.rejected = true;
    }
    state.field_count += 1;
    state.list_bytes += field_size;
    if state.rejected {
        return;
    }
    if add_field(output, name, value) != HpackResult.Ok {
        state.rejected = true;
    }
}

fn decode_indexed(decoder: HpackDecoder&, input: u8[:], cursor: i64&, output: HpackFields&,
    state: HpackDecodeState&) -> HpackResult {
    let index = decode_integer(input, cursor, 7);
    if index <= 0 {
        return HpackResult.Invalid;
    }
    let field = lookup_field(decoder, index);
    if !field.valid {
        return HpackResult.Invalid;
    }
    record_field(output, field.name, field.value, decoder, state);
    state.saw_field = true;
    return HpackResult.Ok;
}

fn decode_literal(decoder: HpackDecoder&, input: u8[:], cursor: i64&, output: HpackFields&,
    state: HpackDecodeState&, mode: HpackLiteralMode) -> HpackResult {
    let name_index = decode_integer(input, cursor, mode.prefix);
    if name_index < 0 {
        return HpackResult.Invalid;
    }
    var name: u8[..16384] = [];
    var value: u8[..16384] = [];
    if name_index == 0 {
        let name_result = decode_string(input, cursor, name);
        if name_result != HpackResult.Ok {
            return name_result;
        }
    } else {
        let field = lookup_field(decoder, name_index);
        if !field.valid {
            return HpackResult.Invalid;
        }
        name.append(field.name);
    }
    let value_result = decode_string(input, cursor, value);
    if value_result != HpackResult.Ok {
        return value_result;
    }
    record_field(output, name, value, decoder, state);
    if mode.incremental {
        let insert_result = insert_dynamic_field(decoder, name, value);
        if insert_result != HpackResult.Ok {
            return insert_result;
        }
    }
    state.saw_field = true;
    return HpackResult.Ok;
}

fn decode(decoder: HpackDecoder&, input: u8[:], output: HpackFields&) -> HpackResult {
    if input.len > 32768 {
        return HpackResult.BlockLimit;
    }
    output.bytes.clear();
    output.fields.clear();
    var state = HpackDecodeState {
    };
    var cursor: i64 = 0;
    while cursor < input.len {
        let first = input[cursor];
        var result = HpackResult.Ok;
        if first & 128 != 0 {
            result = decode_indexed(decoder, input, cursor, output, state);
        } else if first & 64 != 0 {
            result = decode_literal(decoder, input, cursor, output, state, HpackLiteralMode {
                    prefix: 6,
                    incremental: true
                });
        } else if first & 32 != 0 {
            if state.saw_field {
                return HpackResult.Invalid;
            }
            let size = decode_integer(input, cursor, 5);
            result = resize_dynamic_table(decoder, size);
            if size < 0 {
                return HpackResult.TableLimit;
            }
        } else {
            result = decode_literal(decoder, input, cursor, output, state, HpackLiteralMode {
                    prefix: 4,
                    incremental: false
                });
        }
        if result != HpackResult.Ok {
            return result;
        }
    }
    if state.rejected {
        return HpackResult.FieldLimit;
    }
    return HpackResult.Ok;
}
