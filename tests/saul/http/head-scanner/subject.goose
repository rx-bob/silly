import quill from "../../../../vendors/quill";
import silly from "../../../..";

import os;
import std;

fn scan_code(status: silly::HeadResult) -> i32 {
    match status {
        NeedMore => {
            return 0;
        },
        Complete => {
            return 1;
        },
        BadRequest => {
            return 2;
        },
        Truncated => {
            return 3;
        },
        _ => {
            assert(false);
            return -1;
        },
    }
}

fn main() {
    let argv = args();
    assert(argv.len == 2 || argv.len == 3);
    let wire = argv[1];
    var scan = silly::HeadScan {
    };
    for end in 0..(wire.len + 1) {
        let status = silly::scan_head(scan, wire[..end], silly::Limits {
            });
        var at_eof = scan;
        let finished = silly::finish_head(at_eof);
        print(scan_code(status), " ", scan.checked_bytes, " ", scan.head_bytes, " ", scan_code(finished));
    }
    var fields: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(wire, fields, silly::Limits {
        });
    print(silly::head_status(parsed.result), " ", if parsed.framing == silly::BodyFraming.Fixed {
            1
        } else if parsed.framing == silly::BodyFraming.Chunked {
            2
        } else {
            0
        }, " ", parsed.content_length);
    if argv.len == 3 {
        assert(argv[2] == "pipeline");
        assert(parsed.result == silly::HeadResult.Complete);
        var reader = silly::new_body_reader(parsed.framing, parsed.content_length, silly::BodyLimits {
            });
        var output: u8[128] = [0; 128];
        let body = silly::read_body(reader, wire[parsed.head_bytes..], output, 256);
        assert(body.status == silly::BodyStatus.Complete);
        let boundary = parsed.head_bytes + body.consumed;
        var next_fields: silly::HeaderView[>..] = [];
        let next = silly::parse_head(wire[boundary..], next_fields, silly::Limits {
            });
        assert(next.result == silly::HeadResult.Complete);
        print(boundary, " ", output[..body.produced], " ", next.target);
    }

}
