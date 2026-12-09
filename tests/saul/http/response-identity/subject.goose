namespace response_identity_subject;

import hpack from "../../../../src/http2/hpack";
import silly from "../../../..";

import std;

const PROVIDED_DATE: const u8[:] = "Wed, 21 Oct 2015 07:28:00 GMT";
const SERVER_DATE: const u8[:] = "Thu, 01 Jan 1970 00:01:40 GMT";
const TICK_DATE: const u8[:] = "Thu, 01 Jan 1970 00:01:41 GMT";
const BACK_DATE: const u8[:] = "Thu, 01 Jan 1970 00:01:39 GMT";

struct ClockSource {
    second: i64 = 100,
    clock_calls: i64 = 0,
    format_calls: i64 = 0,
}

struct Projection {
    mode: i64 = 0,
    upstream: bool = false,
    configured: bool = false,
    server_input: i64 = 0,
    date_input: i64 = 0,
    missing_date: bool = false,
    final: bool = true,
    clock_valid: bool = true,
    sample: i64 = 100,
    available_budget: bool = true,
    server_output: i64 = 0,
    date_output: i64 = 0,
    server_count: i64 = 0,
    date_count: i64 = 0,
    format_calls: i64 = 0,
    unrelated_count: i64 = 2,
    published: bool = true,
    atomic: bool = true,
    frozen_date: i64 = 0,
    current_date: i64 = 0,
}

fn test_clock(source: ClockSource&) -> i64 {
    source.clock_calls += 1;
    return source.second;
}

fn test_format(source: ClockSource&, second: i64) -> u8[..29] {
    source.format_calls += 1;
    return silly::format_http_date(second);
}

fn mode_value(mode: i64) -> silly::ServerNameMode {
    if mode == 0 {
        return silly::ServerNameMode.On;
    }
    if mode == 1 {
        return silly::ServerNameMode.Off;
    }
    return silly::ServerNameMode.Preserve;
}

fn mode_number(mode: silly::ServerNameMode) -> i64 {
    return match mode {
        On => 0,
        Off => 1,
        Preserve => 2,
    };
}

fn append_inputs(response: silly::Response&, server_input: i64, date_input: i64) {
    if server_input > 0 {
        assert(silly::add_header(response, "Server", if server_input == 2 {
                ""
            } else {
                "upstream"
            })
            == silly::ResponseError.None);
        assert(silly::add_header(response, "sErVeR", "duplicate") == silly::ResponseError.None);
    }
    if date_input > 0 {
        assert(silly::add_header(response, "Date", if date_input == 2 {
                ""
            } else {
                PROVIDED_DATE
            })
            == silly::ResponseError.None);
        assert(silly::add_header(response, "dAtE", "duplicate") == silly::ResponseError.None);
    }
    assert(silly::add_header(response, "X-Trace", "first") == silly::ResponseError.None);
    assert(silly::add_header(response, "x-trace", "second") == silly::ResponseError.None);
}

fn h1_projection(wire: u8[:]) -> Projection {
    var projected = Projection {
    };
    projected.server_count = 0;
    projected.date_count = 0;
    projected.unrelated_count = 0;
    let first_line = find(wire, "\r\n");
    assert(first_line > 0);
    var start = first_line + 2;
    while start < wire.len - 2 {
        let length = find(wire[start..], "\r\n");
        assert(length >= 0);
        if length == 0 {
            break;
        }
        let line = wire[start..start + length];
        let colon = find(line, ":");
        assert(colon > 0);
        assert(colon + 1 < line.len);
        assert(line[colon + 1] == ' ');
        let name = line[..colon];
        let value = line[colon + 2..];
        if silly::header_name_equal(name, "Server") {
            projected.server_count += 1;
            projected.server_output = server_value(value);
        } else if silly::header_name_equal(name, "Date") {
            projected.date_count += 1;
            projected.date_output = date_value(value);
        } else if silly::header_name_equal(name, "X-Trace") {
            projected.unrelated_count += 1;
        }
        start += length + 2;
    }
    return projected;
}

fn h2_projection(fields: hpack::HpackFields&) -> Projection {
    var projected = Projection {
    };
    projected.server_count = 0;
    projected.date_count = 0;
    projected.unrelated_count = 0;
    for field in fields.fields {
        let name = fields.bytes[field.name_offset..field.name_offset + field.name_length];
        let value = fields.bytes[field.value_offset..field.value_offset + field.value_length];
        if name == "server" {
            projected.server_count += 1;
            projected.server_output = server_value(value);
        } else if name == "date" {
            projected.date_count += 1;
            projected.date_output = date_value(value);
        } else if name == "x-trace" {
            projected.unrelated_count += 1;
        }
    }
    return projected;
}

fn server_value(value: u8[:]) -> i64 {
    if value == "configured" {
        return 1;
    }
    if value == "upstream" {
        return 2;
    }
    if value.len == 0 {
        return 2;
    }
    return 0;
}

fn date_value(value: u8[:]) -> i64 {
    if value == PROVIDED_DATE {
        return 1;
    }
    if value.len == 0 {
        return 2;
    }
    if value == SERVER_DATE || value == TICK_DATE || value == BACK_DATE {
        return 3;
    }
    return 0;
}

fn case(output: u8[>..]&, input: Projection) {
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
    append_inputs(response, input.server_input, input.date_input);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    var cache: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
        }];
    var source = ClockSource {
    };
    let identity = silly::ResponseIdentityOptions {
        name: if input.configured {
            "configured"
        } else {
            ""
        },
        mode: mode_value(input.mode),
        emit_missing_proxy_date: input.missing_date,
    };
    assert(silly::select_response_identity_with(response, identity, cache, input.upstream, source,
        test_clock, test_format) == silly::ResponseError.None);
    let h1 = encode_h1_projection(response);
    let h2 = encode_h2_projection(response);
    observe_matrix(output, input, h1, source.format_calls, 0);
    observe_matrix(output, input, h2, source.format_calls, 1);
}

fn encode_h1_projection(response: silly::Response&) -> Projection {
    var head: u8[>..] = [];
    let plan = silly::prepare_response_head(head, response, silly::ResponseWireOptions {
        }, 4096);
    assert(plan.error == silly::ResponseError.None);
    var observed = h1_projection(head);
    observed.published = plan.error == silly::ResponseError.None && head.len > 0;
    observed.atomic = plan.error == silly::ResponseError.None;
    return observed;
}

fn encode_h2_projection(response: silly::Response&) -> Projection {
    var encoded: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    let plan = silly::h2_encode_response(response, silly::ResponseWireOptions {
        }, 32768, encoded);
    assert(plan.error == silly::ResponseError.None);
    var decoder = hpack::HpackDecoder {
    };
    var decoded = hpack::HpackFields {
    };
    assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
    var observed = h2_projection(decoded);
    observed.published = plan.error == silly::ResponseError.None && encoded.len > 0;
    observed.atomic = plan.error == silly::ResponseError.None;
    return observed;
}

fn observe_matrix(output: u8[>..]&, input: Projection, wire: Projection, formats: i64, protocol: i64) {
    var observed = input;
    observed.server_output = wire.server_output;
    observed.date_output = wire.date_output;
    observed.server_count = wire.server_count;
    observed.date_count = wire.date_count;
    observed.format_calls = formats;
    observed.unrelated_count = wire.unrelated_count;
    observed.published = wire.published;
    observed.atomic = wire.atomic;
    observed.current_date = input.sample;
    let label = if input.mode == 2 && input.upstream && input.configured && input.server_input == 1
        && input.date_input == 0 && !input.missing_date && protocol == 0 {
        "preserve-upstream"
    } else if protocol == 0 {
        "h1-matrix"
    } else {
        "h2-matrix"
    };
    row(output, label, select_action(observed), observed);
}

fn select_action(p: Projection) -> u8[>..] {
    return str("{\"name\":\"select\",\"args\":[", p.mode, ",", p.upstream, ",", p.configured,
        ",", p.server_input, ",", p.date_input, ",", p.missing_date, ",", p.final, ",", p.clock_valid,
        ",", p.sample, ",", p.available_budget, "]}");
}

fn state_json(p: Projection) -> u8[>..] {
    return str("{\"mode\":", p.mode, ",\"upstream\":", p.upstream, ",\"configured\":", p.configured,
        ",\"server_input\":", p.server_input, ",\"date_input\":", p.date_input,
        ",\"missing_date\":", p.missing_date, ",\"final\":", p.final, ",\"clock_valid\":", p.clock_valid,
        ",\"sample\":", p.sample, ",\"available_budget\":", p.available_budget,
        ",\"server_output\":", p.server_output, ",\"date_output\":", p.date_output,
        ",\"server_count\":", p.server_count, ",\"date_count\":", p.date_count,
        ",\"format_calls\":", p.format_calls, ",\"unrelated_count\":", p.unrelated_count,
        ",\"published\":", p.published, ",\"atomic\":", p.atomic,
        ",\"frozen_date\":", p.frozen_date, ",\"current_date\":", p.current_date, "}");
}

fn row(output: u8[>..]&, label: u8[:], action: u8[:], p: Projection) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":",
        state_json(p), "}\n");
}

fn initial(output: u8[>..]&) {
    row(output, "init", "[]", Projection {
            final: false,
            clock_valid: false,
            sample: 0,
            published: false,
        });
}

fn matrix(output: u8[>..]&) {
    for mode in 3 {
        for upstream in[false, true] {
            for configured in[false, true] {
                for server_input in 3 {
                    for date_input in 3 {
                        for missing_date in[false, true] {
                            case(output, Projection {
                                    mode: mode,
                                    upstream: upstream,
                                    configured: configured,
                                    server_input: server_input,
                                    date_input: date_input,
                                    missing_date: missing_date,
                                    ..
                                });
                        }
                    }
                }
            }
        }
    }
}

fn invalid_clock(output: u8[>..]&) {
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
    var cache: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
        }];
    var source = ClockSource {
        second: -1,
    };
    let identity = silly::ResponseIdentityOptions {
        mode: silly::ServerNameMode.Off,
    };
    assert(silly::select_response_identity_with(response, identity, cache, false, source,
        test_clock, test_format) == silly::ResponseError.None);
    assert(source.clock_calls == 1);
    assert(source.format_calls == 0);
    var projection = encode_h1_projection(response);
    let h2 = encode_h2_projection(response);
    assert(projection.server_count == h2.server_count);
    assert(projection.date_count == h2.date_count);
    assert(projection.unrelated_count == h2.unrelated_count);
    projection.mode = 1;
    projection.clock_valid = false;
    projection.sample = 0;
    projection.current_date = 0;
    projection.format_calls = source.format_calls;
    row(output, "clock-invalid", select_action(projection), projection);
}

fn nonfinal(output: u8[>..]&) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var body: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: storage,
        output: body,
        phase: silly::ResponsePhase.Preparing,
        status: 103,
        ..
    };
    assert(silly::add_header(response, "X-Trace", "first") == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Trace", "second") == silly::ResponseError.None);
    var cache: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
        }];
    var source = ClockSource {
    };
    let identity = silly::ResponseIdentityOptions {
    };
    assert(silly::select_response_identity_with(response, identity, cache, false, source,
        test_clock, test_format) == silly::ResponseError.None);
    assert(source.clock_calls == 0);
    assert(source.format_calls == 0);
    let interim_fields: silly::HeaderView[2] = [silly::HeaderView {
            name: "X-Trace",
            value: "first",
        }, silly::HeaderView {
            name: "X-Trace",
            value: "second",
        }];
    var interim: u8[>..] = [];
    assert(silly::write_informational_head(interim, 103, interim_fields, 1, 4096)
        == silly::ResponseError.None);
    var projection = h1_projection(interim);
    projection.final = false;
    projection.configured = true;
    projection.format_calls = source.format_calls;
    projection.current_date = 100;
    row(output, "nonfinal", select_action(projection), projection);
}

fn bounded_failure(output: u8[>..]&) {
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
    var cache: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
        }];
    var source = ClockSource {
    };
    let identity = silly::ResponseIdentityOptions {
        name: "configured",
    };
    assert(silly::select_response_identity_with(response, identity, cache, false, source,
        test_clock, test_format) == silly::ResponseError.None);
    let cap = 1;
    var h1: u8[>..] = [];
    let h1_result = silly::prepare_response_head(h1, response, silly::ResponseWireOptions {
        }, cap);
    assert(h1_result.error == silly::ResponseError.HeaderBytesLimit);
    assert(h1.len == 0);
    var encoded: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    encoded.append("sentinel");
    let before = encoded;
    let h2_result = silly::h2_encode_response(response, silly::ResponseWireOptions {
        }, cap, encoded);
    assert(h2_result.error == silly::ResponseError.HeaderBytesLimit);
    let published = h1.len > 0 || encoded != before;
    let atomic = h1.len == 0 && encoded == before;
    var projection = encode_h1_projection(response);
    let h2_fields = encode_h2_projection(response);
    assert(projection.server_output == h2_fields.server_output);
    assert(projection.date_output == h2_fields.date_output);
    projection.configured = true;
    projection.available_budget = cap >= 128;
    projection.format_calls = source.format_calls;
    projection.published = published;
    projection.atomic = atomic;
    projection.current_date = 100;
    row(output, "bounded-failure", select_action(projection), projection);
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    initial(output);
    matrix(output);
    invalid_clock(output);
    nonfinal(output);
    bounded_failure(output);
    return output;
}
