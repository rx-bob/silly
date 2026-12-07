namespace hpack_subject;

import hpack from "../../../../src/http2/hpack";

import std;

struct LookupObservation {
    id: i64 = 0,
    found: bool = false,
}

fn decode_first(decoder: hpack::HpackDecoder&) -> bool {
    var encoded: u8[>..] = [];
    encoded.append([130, 134, 132, 65, 15, 119, 119, 119, 46, 101, 120, 97, 109, 112, 108, 101]);
    encoded.append(".com");
    var fields = hpack::HpackFields {
    };
    return hpack::decode(decoder, encoded, fields) == hpack::HpackResult.Ok;
}

fn decode_second(decoder: hpack::HpackDecoder&) -> bool {
    let encoded: u8[14] = [130, 134, 132, 190, 88, 8, 110, 111, 45, 99, 97, 99, 104, 101];
    var fields = hpack::HpackFields {
    };
    return hpack::decode(decoder, encoded, fields) == hpack::HpackResult.Ok;
}

fn decode_third(decoder: hpack::HpackDecoder&) -> bool {
    var encoded: u8[>..] = [];
    encoded.append([64, 1, 120, 17]);
    for index in 17 {
        encoded.push('v');
    }
    var fields = hpack::HpackFields {
    };
    return hpack::decode(decoder, encoded, fields) == hpack::HpackResult.Ok;
}

fn resize(decoder: hpack::HpackDecoder&, size: i64) -> bool {
    return hpack::resize_dynamic_table(decoder, size) == hpack::HpackResult.Ok;
}

fn lookup(decoder: hpack::HpackDecoder&, relative_index: i64, observation: LookupObservation&) {
    let field = hpack::lookup_field(decoder, 61 + relative_index);
    observation.found = field.valid;
    observation.id = 0;
    if field.valid {
        if field.name == ":authority" {
            observation.id = 1;
        } else if field.name == "cache-control" {
            observation.id = 2;
        } else {
            observation.id = 3;
        }
    }
}

fn insert_oversize(decoder: hpack::HpackDecoder&) -> bool {
    var value: u8[..29] = [];
    for index in 29 {
        value.push('v');
    }
    return hpack::insert_dynamic_field(decoder, "x", value) == hpack::HpackResult.Ok;
}

fn identity(decoder: hpack::HpackDecoder&, relative_index: i64) -> i64 {
    if decoder.entry_count <= relative_index {
        return 0;
    }
    let entry = hpack::lookup_field(decoder, 62 + relative_index);
    if !entry.valid {
        return 0;
    }
    if entry.name == ":authority" {
        return 1;
    }
    if entry.name == "cache-control" {
        return 2;
    }
    return 3;
}

fn entry_size(decoder: hpack::HpackDecoder&, relative_index: i64) -> i64 {
    if decoder.entry_count <= relative_index {
        return 0;
    }
    return decoder.entries[relative_index].size;
}

fn entry_storage(decoder: hpack::HpackDecoder&, relative_index: i64) -> i64 {
    if decoder.entry_count <= relative_index {
        return 0;
    }
    let entry = decoder.entries[relative_index];
    return entry.name_length + entry.value_length;
}

fn snapshot(decoder: hpack::HpackDecoder&, lookup: LookupObservation) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"capacity\":", decoder.table_limit,
        ",\"bytes\":", decoder.byte_count, ",\"storage\":", decoder.storage_bytes,
        ",\"count\":", decoder.entry_count, ",\"newest\":", identity(decoder, 0),
        ",\"older\":", identity(decoder, 1), ",\"newest_size\":", entry_size(decoder, 0),
        ",\"older_size\":", entry_size(decoder, 1), ",\"newest_storage\":", entry_storage(decoder, 0),
        ",\"older_storage\":", entry_storage(decoder, 1), ",\"lookup_id\":", lookup.id,
        ",\"lookup_found\":", lookup.found, "}}");
}
