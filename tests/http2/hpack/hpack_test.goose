namespace hpack_test;

import hpack from "../../../src/http2/hpack";

import std;

fn field_is(fields: hpack::HpackFields&, index: i64, name: u8[:], value: u8[:]) -> bool {
    if index >= fields.fields.len {
        return false;
    }
    let field = fields.fields[index];
    let actual_name = fields.bytes[field.name_offset..field.name_offset + field.name_length];
    let actual_value = fields.bytes[field.value_offset..field.value_offset + field.value_length];
    return actual_name == name && actual_value == value;
}

fn rfc_without_huffman() {
    var decoder = hpack::HpackDecoder {
    };
    var fields = hpack::HpackFields {
    };
    let first: u8[16] = [130, 134, 132, 65, 15, 119, 119, 119, 46, 101, 120, 97, 109, 112, 108, 101];
    var first_block: u8[>..] = [];
    first_block.append(first);
    first_block.append(".com");
    assert(hpack::decode(decoder, first_block, fields) == hpack::HpackResult.Ok);
    assert(fields.fields.len == 4);
    assert(field_is(fields, 0, ":method", "GET"));
    assert(field_is(fields, 1, ":scheme", "http"));
    assert(field_is(fields, 2, ":path", "/"));
    assert(field_is(fields, 3, ":authority", "www.example.com"));
    let second: u8[12] = [130, 134, 132, 190, 88, 8, 110, 111, 45, 99, 97, 99];
    var second_block: u8[>..] = [];
    second_block.append(second);
    second_block.append("he");
    assert(hpack::decode(decoder, second_block, fields) == hpack::HpackResult.Ok);
    assert(fields.fields.len == 5);
    assert(field_is(fields, 3, ":authority", "www.example.com"));
    assert(field_is(fields, 4, "cache-control", "no-cache"));
    assert(decoder.entry_count == 2);
    assert(decoder.byte_count == 110);
    let third: u8[22] = [
        130, 135, 133, 191, 64, 10, 99, 117, 115, 116, 111, 109, 45, 107, 101, 121, 12, 99,
        117, 115, 116, 111
    ];
    var third_block: u8[>..] = [];
    third_block.append(third);
    third_block.append("m-value");
    assert(hpack::decode(decoder, third_block, fields) == hpack::HpackResult.Ok);
    assert(fields.fields.len == 5);
    assert(field_is(fields, 3, ":authority", "www.example.com"));
    assert(field_is(fields, 4, "custom-key", "custom-value"));
}

fn rfc_with_huffman() {
    var decoder = hpack::HpackDecoder {
    };
    var fields = hpack::HpackFields {
    };
    let first: u8[16] = [130, 134, 132, 65, 140, 241, 227, 194, 229, 242, 58, 107, 160, 171, 144, 244];
    var first_block: u8[>..] = [];
    first_block.append(first);
    first_block.push(255);
    assert(hpack::decode(decoder, first_block, fields) == hpack::HpackResult.Ok);
    assert(fields.fields.len == 4);
    assert(field_is(fields, 3, ":authority", "www.example.com"));
    let second: u8[12] = [130, 134, 132, 190, 88, 134, 168, 235, 16, 100, 156, 191];
    assert(hpack::decode(decoder, second, fields) == hpack::HpackResult.Ok);
    assert(fields.fields.len == 5);
    assert(field_is(fields, 3, ":authority", "www.example.com"));
    assert(field_is(fields, 4, "cache-control", "no-cache"));
    let third: u8[24] = [
        130, 135, 133, 191, 64, 136, 37, 168, 73, 233, 91, 169, 125, 127, 137, 37, 168, 73,
        233, 91, 184, 232, 180, 191
    ];
    assert(hpack::decode(decoder, third, fields) == hpack::HpackResult.Ok);
    assert(fields.fields.len == 5);
    assert(field_is(fields, 4, "custom-key", "custom-value"));
}

fn dynamic_table_bounds_and_owned_fields() {
    var decoder = hpack::HpackDecoder {
    };
    var first = hpack::HpackFields {
    };
    let insertion: u8[9] = [64, 3, 102, 111, 111, 3, 98, 97, 114];
    assert(hpack::decode(decoder, insertion, first) == hpack::HpackResult.Ok);
    assert(decoder.byte_count == 38);
    assert(decoder.entry_count == 1);
    var second = hpack::HpackFields {
    };
    let reuse: u8[1] = [190];
    assert(hpack::decode(decoder, reuse, second) == hpack::HpackResult.Ok);
    assert(field_is(second, 0, "foo", "bar"));
    let shrink: u8[1] = [32];
    assert(hpack::decode(decoder, shrink, second) == hpack::HpackResult.Ok);
    assert(decoder.table_limit == 0);
    assert(decoder.entry_count == 0);
    assert(field_is(first, 0, "foo", "bar"));
    var oversized: u8[..4096] = [];
    for index in 4065 {
        oversized.push('v');
    }
    assert(hpack::insert_dynamic_field(decoder, "x", oversized) == hpack::HpackResult.Ok);
    assert(decoder.entry_count == 0);
    assert(decoder.byte_count == 0);
    assert(decoder.storage_bytes == 0);
}

fn oldest_dynamic_entry_evicted_on_insert() {
    var decoder = hpack::HpackDecoder {
    };
    assert(hpack::resize_dynamic_table(decoder, 110) == hpack::HpackResult.Ok);
    var fields = hpack::HpackFields {
    };
    var first: u8[>..] = [];
    first.append([64, 1, 97, 24]);
    for index in 24 {
        first.push('a');
    }
    assert(hpack::decode(decoder, first, fields) == hpack::HpackResult.Ok);
    var second: u8[>..] = [];
    second.append([64, 1, 98, 20]);
    for index in 20 {
        second.push('b');
    }
    assert(hpack::decode(decoder, second, fields) == hpack::HpackResult.Ok);
    assert(decoder.entry_count == 2);
    assert(decoder.byte_count == 110);
    var third: u8[>..] = [];
    third.append([64, 1, 99, 17]);
    for index in 17 {
        third.push('c');
    }
    assert(hpack::decode(decoder, third, fields) == hpack::HpackResult.Ok);
    assert(decoder.entry_count == 2);
    assert(decoder.byte_count == 103);
    assert(decoder.storage_bytes == 39);
    assert(field_is(fields, 0, "c", "ccccccccccccccccc"));
    let newest = hpack::lookup_field(decoder, 62);
    let older = hpack::lookup_field(decoder, 63);
    let evicted = hpack::lookup_field(decoder, 64);
    assert(newest.valid);
    assert(newest.name == "c");
    assert(older.valid);
    assert(older.name == "b");
    assert(!evicted.valid);
}

fn refused_fields_keep_compression_state() {
    var decoder = hpack::HpackDecoder {
        max_header_count: 0,
    };
    var fields = hpack::HpackFields {
    };
    let insertion_and_reference: u8[10] = [64, 3, 102, 111, 111, 3, 98, 97, 114, 190];
    assert(hpack::decode(decoder, insertion_and_reference, fields) == hpack::HpackResult.FieldLimit);
    assert(decoder.entry_count == 1);
    decoder.max_header_count = 128;
    let reference: u8[1] = [190];
    assert(hpack::decode(decoder, reference, fields) == hpack::HpackResult.Ok);
    assert(field_is(fields, 0, "foo", "bar"));
}

fn encoder_interoperability() {
    var fields = hpack::HpackFields {
    };
    fields.bytes.append(":status200x-testokauthorizationsecret");
    fields.fields.push(hpack::HpackField {
            name_offset: 0,
            name_length: 7,
            value_offset: 7,
            value_length: 3,
        });
    fields.fields.push(hpack::HpackField {
            name_offset: 10,
            name_length: 6,
            value_offset: 16,
            value_length: 2,
        });
    fields.fields.push(hpack::HpackField {
            name_offset: 18,
            name_length: 13,
            value_offset: 31,
            value_length: 6,
        });
    var encoded: u8[..32768] = [];
    assert(hpack::encode(fields, encoded, 4096) == hpack::HpackResult.Ok);
    let expected: u8[22] = [
        32, 136, 0, 6, 120, 45, 116, 101, 115, 116, 2, 111, 107, 31, 8, 6, 115, 101, 99, 114,
        101, 116
    ];
    assert(encoded.len == 22);
    for index in 22 {
        assert(encoded[index] == expected[index]);
    }
    var decoder = hpack::HpackDecoder {
    };
    var decoded = hpack::HpackFields {
    };
    assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
    assert(field_is(decoded, 0, ":status", "200"));
    assert(field_is(decoded, 1, "x-test", "ok"));
    assert(field_is(decoded, 2, "authorization", "secret"));
    assert(hpack::encode(fields, encoded, 40) == hpack::HpackResult.FieldLimit);
}

fn encoder_large_block() {
    var fields = hpack::HpackFields {
    };
    let value: u8[125] = ['x'; 125];
    for index in 128 {
        let start = fields.bytes.len;
        fields.bytes.append("x-a");
        fields.bytes.append(value);
        fields.fields.push(hpack::HpackField {
                name_offset: start,
                name_length: 3,
                value_offset: start + 3,
                value_length: value.len,
            });
    }
    var encoded: u8[..32768] = [];
    assert(hpack::encode(fields, encoded, 32768) == hpack::HpackResult.Ok);
    assert(encoded.len > 16384);
    var decoder = hpack::HpackDecoder {
        max_header_list_size: 32768,
        ..
    };
    var decoded = hpack::HpackFields {
    };
    assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
    assert(decoded.fields.len == 128);
    assert(field_is(decoded, 127, "x-a", value));

    fields.fields.clear();
    fields.bytes.clear();
    let long: u8[4096] = ['z'; 4096];
    fields.bytes.append("x-long");
    fields.bytes.append(long);
    fields.fields.push(hpack::HpackField {
            name_offset: 0,
            name_length: 6,
            value_offset: 6,
            value_length: long.len,
        });
    assert(hpack::encode(fields, encoded, 32768) == hpack::HpackResult.Ok);
    assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
    assert(field_is(decoded, 0, "x-long", long));
}

fn rejects_bad_huffman_and_oversized_blocks() {
    var decoder = hpack::HpackDecoder {
    };
    var fields = hpack::HpackFields {
    };
    let invalid: u8[3] = [0, 129, 255];
    assert(hpack::decode(decoder, invalid, fields) == hpack::HpackResult.HuffmanError);
    var large: u8[..32769] = [];
    for index in 32769 {
        large.push(0);
    }
    assert(hpack::decode(decoder, large, fields) == hpack::HpackResult.BlockLimit);
}

fn::main() {
    hpack_test::rfc_without_huffman();
    hpack_test::rfc_with_huffman();
    hpack_test::dynamic_table_bounds_and_owned_fields();
    hpack_test::oldest_dynamic_entry_evicted_on_insert();
    hpack_test::refused_fields_keep_compression_state();
    hpack_test::encoder_interoperability();
    hpack_test::encoder_large_block();
    hpack_test::rejects_bad_huffman_and_oversized_blocks();
    print("hpack unit tests passed");
}
