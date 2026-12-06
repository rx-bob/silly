namespace chunk_body_binding;

import silly from "../../../..";

import std;

struct Observation {
    status: silly::BodyStatus,
    consumed: i64,
    produced: i64,
    decoded: i64,
    overhead: i64,
    remaining: i64,
    output: u8[>..],
}

fn observe(wire: const u8[:], finish: bool) -> Observation {
    var reader = silly::new_body_reader(silly::BodyFraming.Chunked, 0, silly::BodyLimits {
        });
    var output: u8[>..] = [];
    var consumed: i64 = 0;
    loop {
        var buffer: u8[64] = [0; 64];
        let result = silly::read_body(reader, wire[consumed..], buffer, buffer.len);
        output.append(buffer[..result.produced]);
        consumed += result.consumed;
        if result.consumed == 0 || reader.status != silly::BodyStatus.NeedInput {
            break;
        }
    }
    if finish && reader.status == silly::BodyStatus.NeedInput {
        silly::finish_body(reader);
    }
    return Observation {
        status: reader.status,
        consumed: consumed,
        produced: output.len,
        decoded: reader.decoded_bytes,
        overhead: reader.overhead_bytes,
        remaining: reader.remaining,
        output: output,
    };
}

fn complete(wire: const u8[:], decoded: const u8[:]) -> bool {
    let result = observe(wire, false);
    return result.status == silly::BodyStatus.Complete && result.output == decoded &&
    result.produced == decoded.len && result.decoded == decoded.len;
}

fn malformed(wire: const u8[:], consumed: i64) -> bool {
    let result = observe(wire, false);
    return result.status == silly::BodyStatus.BadFraming && result.consumed == consumed;
}

fn truncated(wire: const u8[:], decoded: const u8[:]) -> bool {
    let result = observe(wire, true);
    return result.status == silly::BodyStatus.Truncated && result.output == decoded &&
    result.produced == decoded.len && result.decoded == decoded.len;
}
