namespace response_identity_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

struct ClockProbe {
    second: i64 = 0,
    calls: i64 = 0,
    formats: i64 = 0,
}

fn sample(probe: ClockProbe&) -> i64 {
    probe.calls += 1;
    return probe.second;
}

fn render(probe: ClockProbe&, second: i64) -> u8[..29] {
    probe.formats += 1;
    return silly::format_http_date(second);
}

struct CaptureOptions {
    upstream: bool = false,
    missing_date: bool = true,
    explicit_date: bool = false,
    status: i32 = 200,
}

fn capture(cache: silly::ResponseDateCache[:], probe: ClockProbe&, output: u8[>..]&,
    expected: u8[:], options: CaptureOptions = CaptureOptions {
    }) {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var body: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
            ..
        },
        header_fields: fields,
        header_bytes: bytes,
        output: body,
        phase: silly::ResponsePhase.Prepared,
        status: options.status,
        ..
    };
    if options.explicit_date {
        assert(silly::add_header(response, "dAtE", expected) == silly::ResponseError.None);
        assert(silly::add_header(response, "Date", "discard") == silly::ResponseError.None);
    }
    assert(silly::select_response_identity_with(response, silly::ResponseIdentityOptions {
            name: "fixture",
            emit_missing_proxy_date: options.missing_date,
            ..
        }, cache, options.upstream, probe, sample, render) == silly::ResponseError.None);
    if options.status < 200 {
        assert(fields.len == 0);
        return;
    }
    verify_h1(response, output, expected, options.explicit_date);
    verify_h2(response, expected, options.explicit_date);
}

fn verify_h1(response: silly::Response&, output: u8[>..]&, expected: u8[:], explicit_date: bool) {
    let selected = silly::prepare_response_head(output, response, silly::ResponseWireOptions {
            ..
        }, 4096);
    assert(selected.error == silly::ResponseError.None);
    assert(find(output, "Server: fixture\r\n") >= 0);
    if expected.len == 0 && !explicit_date {
        assert(find(output, "Date: ") < 0);
    } else {
        let name = if explicit_date {
            "dAtE"
        } else {
            "Date"
        };
        assert(find(output, str(name, ": ", expected, "\r\n")) >= 0);
    }
    assert(find(output, "discard") < 0);

    var failed: u8[>..] = [];
    assert(silly::prepare_response_head(failed, response, silly::ResponseWireOptions {
            ..
        }, output.len - 1).error
        == silly::ResponseError.HeaderBytesLimit);
    assert(failed.len == 0);
    assert(silly::prepare_response_head(failed, response, silly::ResponseWireOptions {
            ..
        }, output.len).error
        == silly::ResponseError.None);
    assert(failed == output);
}

fn verify_h2(response: silly::Response&, expected: u8[:], explicit_date: bool) {
    var h2: u8[..32768] = [];
    let h2_plan = silly::h2_encode_response(response, silly::ResponseWireOptions {
            ..
        }, 10000, h2);
    assert(h2_plan.error == silly::ResponseError.None);
    var decoded = hpack::HpackFields {
        ..
    };
    var decoder = hpack::HpackDecoder {
        ..
    };
    assert(hpack::decode(decoder, h2, decoded) == hpack::HpackResult.Ok);
    var dates: i64 = 0;
    var servers: i64 = 0;
    for field in decoded.fields {
        let name = hpack::field_name(decoded, field);
        let value = hpack::field_value(decoded, field);
        if name == "date" {
            dates += 1;
            assert(value == expected);
        } else if name == "server" {
            servers += 1;
            assert(value == "fixture");
        }
    }
    assert(servers == 1);
    assert(dates == (if expected.len == 0 && !explicit_date {
            0
        } else {
            1
        }));

    let limit = h2_plan.header_list_bytes;
    let old = h2;
    assert(silly::h2_encode_response(response, silly::ResponseWireOptions {
            ..
        }, limit - 1, h2).error
        == silly::ResponseError.HeaderBytesLimit);
    assert(old == h2);
    let exact = silly::h2_encode_response(response, silly::ResponseWireOptions {
            ..
        }, limit, h2);
    assert(exact.error == silly::ResponseError.None);
    assert(exact.header_list_bytes == limit);
    assert(old == h2);
    let compressed = h2.len;
    assert(silly::h2_encode_response(response, silly::ResponseWireOptions {
        }, limit, h2, "", compressed - 1).error
        == silly::ResponseError.HeaderBytesLimit);
    assert(old == h2);
    assert(silly::h2_encode_response(response, silly::ResponseWireOptions {
        }, limit, h2, "", compressed).error
        == silly::ResponseError.None);
    assert(old == h2);
}

fn check_cache() {
    var owner: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
            ..
        }];
    var other: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
            ..
        }];
    var probe = ClockProbe {
        ..
    };
    var second_probe = ClockProbe {
        ..
    };
    var old: u8[>..] = [];
    capture(owner, probe, old, "Thu, 01 Jan 1970 00:00:00 GMT");
    for i in 63 {
        var output: u8[>..] = [];
        capture(owner, probe, output, "Thu, 01 Jan 1970 00:00:00 GMT");
    }
    assert(probe.calls == 64);
    assert(probe.formats == 1);
    {
        var output: u8[>..] = [];
        capture(other, second_probe, output, "Thu, 01 Jan 1970 00:00:00 GMT");
        assert(second_probe.calls == 1);
        assert(second_probe.formats == 1);
    }
    probe.second = 1;
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "Thu, 01 Jan 1970 00:00:01 GMT");
        assert(find(old, "Thu, 01 Jan 1970 00:00:00 GMT") >= 0);
    }
    probe.second = 0;
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "Thu, 01 Jan 1970 00:00:00 GMT");
    }
    assert(probe.formats == 3);
    assert(probe.calls == 66);
    probe.second = -1;
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "");
    }
    assert(!owner[0].valid);
    assert(probe.formats == 3);
    probe.second = 0;
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "Thu, 01 Jan 1970 00:00:00 GMT");
    }
    assert(probe.formats == 4);
    assert(probe.calls == 68);
    check_suppressed(owner, probe);
    print("response identity deterministic owner cache and atomic head boundaries passed");
}

fn check_suppressed(owner: silly::ResponseDateCache[:], probe: ClockProbe&) {
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "historical", CaptureOptions {
                explicit_date: true,
                ..
            });
    }
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "", CaptureOptions {
                upstream: true,
                missing_date: false,
                ..
            });
    }
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "", CaptureOptions {
                status: 103,
                ..
            });
    }
    {
        var output: u8[>..] = [];
        capture(owner, probe, output, "", CaptureOptions {
                explicit_date: true,
                ..
            });
    }
    assert(probe.formats == 4);
    assert(probe.calls == 68);
}

fn::main() {
    response_identity_test::check_cache();
}
