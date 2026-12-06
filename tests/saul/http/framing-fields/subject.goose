namespace framing_fields_binding;

import silly from "../../../..";

import std;

struct Observation {
    result: silly::HeadResult,
    framing: silly::BodyFraming,
    length: i64,
}

fn observe(fields: const u8[:]) -> Observation {
    let wire = str("POST / HTTP/1.1\r\nHost: local\r\n", fields, "\r\n");
    var headers: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(wire, headers, silly::Limits {
        });
    return Observation {
        result: parsed.result,
        framing: parsed.framing,
        length: parsed.content_length,
    };
}

fn fixed(value: const u8[:], expected: i64) -> bool {
    let result = observe(str("Content-Length: ", value, "\r\n"));
    return result.result == silly::HeadResult.Complete &&
    result.framing == silly::BodyFraming.Fixed && result.length == expected;
}

fn chunked(value: const u8[:]) -> bool {
    let result = observe(str("Transfer-Encoding: ", value, "\r\n"));
    return result.result == silly::HeadResult.Complete &&
    result.framing == silly::BodyFraming.Chunked;
}

fn rejected(fields: const u8[:], expected: silly::HeadResult) -> bool {
    let result = observe(fields);
    return result.result == expected;
}
