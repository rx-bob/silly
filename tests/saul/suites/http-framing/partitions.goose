import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

fn body_partitions(framing: silly::BodyFraming, length: i64, wire: const u8[:],
    boundary: i64, expected: const u8[:], status: silly::BodyStatus) {
    var initial = silly::new_body_reader(framing, length, silly::BodyLimits {
        });
    assert(wire.len <= 128);
    pressure_edges(framing, length, wire);
    for end in 0..(wire.len + 1) {
        var canonical = initial;
        var reference: u8[128] = [0; 128];
        let full = silly::read_body(canonical, wire[..end], reference, 128);
        for cut in 0..(end + 1) {
            var reader = initial;
            var output: u8[128] = [0; 128];
            let first = silly::read_body(reader, wire[..cut], output, 128);
            let second = silly::read_body(reader, wire[first.consumed..end], output[first.produced..], 128);
            assert(reader == canonical);
            assert(second.status == full.status);
            assert(first.consumed + second.consumed == full.consumed);
            assert(first.produced + second.produced == full.produced);
            assert(output[..full.produced] == reference[..full.produced]);
        }
        if end == wire.len {
            assert(full.consumed == boundary);
            assert(full.status == status);
            assert(reference[..full.produced] == expected);
        }
    }
}

fn pressure_edges(framing: silly::BodyFraming, length: i64, wire: const u8[:]) {
    let initial = silly::new_body_reader(framing, length, silly::BodyLimits {
        });
    assert(wire.len <= 128);
    for start in 0..(wire.len + 1) {
        var prefix = initial;
        var decoded: u8[128] = [0; 128];
        let first = silly::read_body(prefix, wire[..start], decoded, 128);
        if first.consumed < start {
            break;
        }
        for end in start..(wire.len + 1) {
            for capacity in[0, 1, 3, 128] {
                for work in[1, 2, 128] {
                    var paused = prefix;
                    var output: u8[128] = [42; 128];
                    let step = silly::read_body(paused, wire[start..end], output[..capacity], work);
                    assert(step.consumed <= min(end - start, work));
                    assert(step.produced <= capacity);
                    var canonical = initial;
                    var reference: u8[128] = [0; 128];
                    let progress = silly::read_body(canonical, wire[..start + step.consumed], reference, 128);
                    assert(progress.consumed == start + step.consumed);
                    assert(reference[first.produced..progress.produced] == output[..step.produced]);
                    var normalized = paused;
                    if step.status == silly::BodyStatus.NeedOutput || step.status == silly::BodyStatus.Progress {
                        normalized.status = silly::BodyStatus.NeedInput;
                    }
                    assert(normalized == canonical);
                    let resumed = silly::read_body(paused, wire[start + step.consumed..], output, 128);
                    var expected_output: u8[128] = [0; 128];
                    let expected = silly::read_body(canonical, wire[start + step.consumed..], expected_output, 128);
                    assert(resumed == expected);
                    assert(paused == canonical);
                    assert(output[..resumed.produced] == expected_output[..expected.produced]);
                }
            }
        }
    }
}

fn head_partitions(wire: const u8[:], boundary: i64) {
    for end in 0..(wire.len + 1) {
        var canonical = silly::HeadScan {
        };
        silly::scan_head(canonical, wire[..end], silly::Limits {
            });
        for cut in 0..(end + 1) {
            var scan = silly::HeadScan {
            };
            silly::scan_head(scan, wire[..cut], silly::Limits {
                });
            silly::scan_head(scan, wire[..end], silly::Limits {
                });
            assert(scan == canonical);
        }
        if end >= boundary {
            assert(canonical.result == silly::HeadResult.Complete);
            assert(canonical.head_bytes == boundary);
        }
    }
}

fn pipeline(head: const u8[:], body: const u8[:], decoded: const u8[:]) {
    let next = "GET /next HTTP/1.0\r\n\r\n";
    let wire = str(head, body, next);
    head_partitions(wire, head.len);
    var fields: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(wire, fields, silly::Limits {
        });
    assert(parsed.result == silly::HeadResult.Complete);
    assert(parsed.head_bytes == head.len);
    body_partitions(parsed.framing, parsed.content_length, wire[parsed.head_bytes..],
        body.len, decoded, silly::BodyStatus.Complete);
    assert(wire[parsed.head_bytes + body.len..] == next);
}

fn main() {
    pipeline("POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 3\r\n\r\n", "a\x00b", "a\x00b");
    let head = "POST / HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n";
    pipeline(head, "0\r\n\r\n", "");
    pipeline(head, "2;x=y\r\na\x00\r\n1\r\n\xff\r\n00\r\nX-T: yes\r\n\r\n", "a\x00\xff");
    body_partitions(silly::BodyFraming.Chunked, 0, "1\r\na!NEXT", 5, "a", silly::BodyStatus.BadFraming);
    body_partitions(silly::BodyFraming.Chunked, 0, "2\r\na", 4, "a", silly::BodyStatus.NeedInput);
    print("All delivery partitions matched for three pipelines and two incomplete or malformed body fixtures");
}
