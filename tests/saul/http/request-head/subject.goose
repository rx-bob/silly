namespace request_head_binding;

import silly from "../../../..";

import std;

struct Observation {
    result: silly::HeadResult,
    framing: silly::BodyFraming,
    length: i64,
}

struct RequestInput {
    http11: bool,
    hosts: i64,
    fixed: bool,
    length: i64,
    chunked: bool,
}

fn parse(input: RequestInput) -> Observation {
    var wire = str("POST / HTTP/1.", if input.http11 {
            "1"
        } else {
            "0"
        }, "\r\n");
    for i in input.hosts {
        wire.append("Host: local\r\n");
    }
    if input.fixed {
        wire.append(str("Content-Length: ", input.length, "\r\n"));
    }
    if input.chunked {
        wire.append("Transfer-Encoding: chunked\r\n");
    }
    wire.append("\r\n");
    var fields: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(wire, fields, silly::Limits {
        });
    return Observation {
        result: parsed.result,
        framing: parsed.framing,
        length: parsed.content_length,
    };
}

fn is_decision(input: RequestInput, decision: silly::BodyFraming, expected_length: i64) -> bool {
    let result = parse(input);
    return result.result == silly::HeadResult.Complete && result.framing == decision &&
    result.length == expected_length;
}

fn is_bad(input: RequestInput) -> bool {
    let result = parse(input);
    return result.result == silly::HeadResult.BadRequest;
}
