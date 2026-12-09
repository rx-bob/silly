namespace response_identity_subject;

import hpack from "../../../../src/http2/hpack";
import silly from "../../../..";

import std;

import.subject;

struct FrozenBytes {
    h1_snapshot: u8[..16384] = [],
    h2: u8[..silly::H2_HEADER_BLOCK_MAX] = [],
    h2_snapshot: u8[..silly::H2_HEADER_BLOCK_MAX] = [],
    h1: u8[>..] = [],
}

fn frozen_head(output: u8[>..]&) {
    var cache: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
        }];
    var source = ClockSource {
    };
    var bytes = FrozenBytes {
    };
    frozen_original(output, cache, source, bytes);
    bytes.h1_snapshot.append(bytes.h1);
    bytes.h2_snapshot.append(bytes.h2);
    let updated = frozen_forward(output, cache, source, bytes);
    assert(bytes.h1 == bytes.h1_snapshot);
    assert(bytes.h2 == bytes.h2_snapshot);
    frozen_rewind(output, cache, source, bytes, updated);
    assert(bytes.h1 == bytes.h1_snapshot);
    assert(bytes.h2 == bytes.h2_snapshot);
}

fn frozen_identity() -> silly::ResponseIdentityOptions {
    return silly::ResponseIdentityOptions {
        mode: silly::ServerNameMode.Off,
    };
}

fn frozen_original(output: u8[>..]&, cache: silly::ResponseDateCache[:], source: ClockSource&,
    bytes: FrozenBytes&) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var body: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: storage,
        output: body,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    append_inputs(response, 0, 0);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    let identity = frozen_identity();
    assert(silly::select_response_identity_with(response, identity, cache, false, source,
        test_clock, test_format) == silly::ResponseError.None);
    let old_h1 = silly::prepare_response_head(bytes.h1, response, silly::ResponseWireOptions {
        }, 4096);
    assert(old_h1.error == silly::ResponseError.None);
    let old_h1_fields = h1_projection(bytes.h1);
    assert(old_h1_fields.date_output == 3);
    assert(find(bytes.h1, SERVER_DATE) >= 0);
    let old_h2 = silly::h2_encode_response(response, silly::ResponseWireOptions {
        }, 32768, bytes.h2);
    assert(old_h2.error == silly::ResponseError.None);
    var old_decoder = hpack::HpackDecoder {
    };
    var old_decoded = hpack::HpackFields {
    };
    assert(hpack::decode(old_decoder, bytes.h2, old_decoded) == hpack::HpackResult.Ok);
    let old_h2_fields = h2_projection(old_decoded);
    assert(old_h2_fields.date_output == 3);

    var frozen = bounded_terminal_state();
    frozen.frozen_date = 100;
    frozen.current_date = 100;
    row(output, "freeze", "{\"name\":\"freeze\",\"args\":[100]}", frozen);
}

fn frozen_forward(output: u8[>..]&, cache: silly::ResponseDateCache[:], source: ClockSource&,
    bytes: FrozenBytes&) -> Projection {
    let identity = frozen_identity();
    source.second = 101;
    var next_fields: silly::HeaderField[>..] = [];
    var next_storage: u8[>..] = [];
    var next_body: u8[>..] = [];
    var next = silly::Response {
        limits: silly::Limits {
        },
        header_fields: next_fields,
        header_bytes: next_storage,
        output: next_body,
        ..
    };
    assert(silly::begin_response(next, 200) == silly::ResponseError.None);
    append_inputs(next, 0, 0);
    assert(silly::prepare_response(next) == silly::ResponseError.None);
    assert(silly::select_response_identity_with(next, identity, cache, false, source,
        test_clock, test_format) == silly::ResponseError.None);
    assert(source.format_calls == 2);
    var next_h1: u8[>..] = [];
    let next_h1_plan = silly::prepare_response_head(next_h1, next, silly::ResponseWireOptions {
        }, 4096);
    assert(next_h1_plan.error == silly::ResponseError.None);
    var next_h2: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    let next_h2_plan = silly::h2_encode_response(next, silly::ResponseWireOptions {
        }, 32768, next_h2);
    assert(next_h2_plan.error == silly::ResponseError.None);
    var next_decoder = hpack::HpackDecoder {
    };
    var next_decoded = hpack::HpackFields {
    };
    assert(hpack::decode(next_decoder, next_h2, next_decoded) == hpack::HpackResult.Ok);
    let next_h1_fields = h1_projection(next_h1);
    let next_h2_fields = h2_projection(next_decoded);
    assert(next_h1_fields.date_output == 3);
    assert(next_h2_fields.date_output == 3);
    assert(find(next_h1, TICK_DATE) >= 0);
    assert(decoded_field(next_decoded, "date") == TICK_DATE);
    assert(bytes.h1 == bytes.h1_snapshot);
    assert(bytes.h2 == bytes.h2_snapshot);
    var frozen = bounded_terminal_state();
    frozen.frozen_date = 100;
    frozen.current_date = 101;
    frozen.sample = 101;
    row(output, "tick", "{\"name\":\"tick\",\"args\":[101]}", frozen);
    let after_tick_h1 = frozen_projection(next_h1_fields, source.format_calls - 1,
        next_h1_plan.error == silly::ResponseError.None && next_h1.len > 0,
        next_h1_plan.error == silly::ResponseError.None, 101, 100);
    row(output, "frozen-old-head", select_action(after_tick_h1), after_tick_h1);
    let after_tick_h2 = frozen_projection(next_h2_fields, source.format_calls - 1,
        next_h2_plan.error == silly::ResponseError.None && next_h2.len > 0,
        next_h2_plan.error == silly::ResponseError.None, 101, 100);
    row(output, "frozen-h2-after-tick", select_action(after_tick_h2), after_tick_h2);
    return after_tick_h2;
}

fn frozen_rewind(output: u8[>..]&, cache: silly::ResponseDateCache[:], source: ClockSource&,
    bytes: FrozenBytes&, previous: Projection) {
    let identity = frozen_identity();
    source.second = 99;
    var rewind_fields: silly::HeaderField[>..] = [];
    var rewind_storage: u8[>..] = [];
    var rewind_body: u8[>..] = [];
    var rewound = silly::Response {
        limits: silly::Limits {
        },
        header_fields: rewind_fields,
        header_bytes: rewind_storage,
        output: rewind_body,
        ..
    };
    assert(silly::begin_response(rewound, 200) == silly::ResponseError.None);
    append_inputs(rewound, 0, 0);
    assert(silly::prepare_response(rewound) == silly::ResponseError.None);
    assert(silly::select_response_identity_with(rewound, identity, cache, false, source,
        test_clock, test_format) == silly::ResponseError.None);
    assert(cache[0].second == 99);
    assert(source.format_calls == 3);
    var rewind_h1: u8[>..] = [];
    let rewind_h1_plan = silly::prepare_response_head(rewind_h1, rewound, silly::ResponseWireOptions {
        }, 4096);
    var rewind_h2: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    let rewind_h2_plan = silly::h2_encode_response(rewound, silly::ResponseWireOptions {
        }, 32768, rewind_h2);
    var rewind_decoder = hpack::HpackDecoder {
    };
    var rewind_decoded = hpack::HpackFields {
    };
    assert(hpack::decode(rewind_decoder, rewind_h2, rewind_decoded) == hpack::HpackResult.Ok);
    let rewind_h1_fields = h1_projection(rewind_h1);
    let rewind_h2_fields = h2_projection(rewind_decoded);
    assert(rewind_h1_plan.error == silly::ResponseError.None);
    assert(rewind_h2_plan.error == silly::ResponseError.None);
    assert(rewind_h1_fields.date_output == 3);
    assert(rewind_h2_fields.date_output == 3);
    assert(find(rewind_h1, BACK_DATE) >= 0);
    assert(decoded_field(rewind_decoded, "date") == BACK_DATE);
    assert(bytes.h1 == bytes.h1_snapshot);
    assert(bytes.h2 == bytes.h2_snapshot);
    var frozen = previous;
    frozen.current_date = 99;
    frozen.sample = 99;
    row(output, "tick", "{\"name\":\"tick\",\"args\":[99]}", frozen);
    let after_rewind_h1 = frozen_projection(rewind_h1_fields, 1, rewind_h1.len > 0,
        rewind_h1_plan.error == silly::ResponseError.None, 99, 100);
    row(output, "rewound-h1", select_action(after_rewind_h1), after_rewind_h1);
    let after_rewind_h2 = frozen_projection(rewind_h2_fields, 1, rewind_h2.len > 0,
        rewind_h2_plan.error == silly::ResponseError.None, 99, 100);
    row(output, "rewound-h2", select_action(after_rewind_h2), after_rewind_h2);
}

fn frozen_projection(wire: Projection, formats: i64, published: bool, atomic: bool,
    sample: i64, frozen_date: i64) -> Projection {
    return Projection {
        mode: 1,
        upstream: false,
        configured: false,
        server_input: 0,
        date_input: 0,
        missing_date: false,
        final: true,
        clock_valid: true,
        sample: sample,
        available_budget: true,
        server_output: wire.server_output,
        date_output: wire.date_output,
        server_count: wire.server_count,
        date_count: wire.date_count,
        format_calls: formats,
        unrelated_count: wire.unrelated_count,
        published: published,
        atomic: atomic,
        frozen_date: frozen_date,
        current_date: sample,
    };
}

fn decoded_field(fields: hpack::HpackFields&, name: u8[:]) -> u8[:] {
    for field in fields.fields {
        let field_name = fields.bytes[field.name_offset..field.name_offset + field.name_length];
        if field_name == name {
            return fields.bytes[field.value_offset..field.value_offset + field.value_length];
        }
    }
    return "";
}

fn bounded_terminal_state() -> Projection {
    return Projection {
        mode: 0,
        upstream: false,
        configured: true,
        server_input: 0,
        date_input: 0,
        missing_date: false,
        final: true,
        clock_valid: true,
        sample: 100,
        available_budget: false,
        server_output: 1,
        date_output: 3,
        server_count: 1,
        date_count: 1,
        format_calls: 1,
        unrelated_count: 2,
        published: false,
        atomic: true,
        current_date: 100,
    };
}

fn frozen_trace() -> u8[>..] {
    var output: u8[>..] = [];
    frozen_head(output);
    return output;
}
