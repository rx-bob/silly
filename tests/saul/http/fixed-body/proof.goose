import quill from "../../../../vendors/quill";
import silly from "../../../..";

export fn fixed_step(length: i64, already: i64, offered: i64, bytes: i64) -> bool {
    var reader = silly::new_body_reader(silly::BodyFraming.Fixed, length - already,
        silly::BodyLimits {
            bytes_max: length,
            ..
        });
    if reader.remaining != length - already || reader.decoded_bytes != 0 {
        return false;
    }
    reader.decoded_bytes = already;
    var input: u8[8] = [0; 8];
    var output: u8[8] = [0; 8];
    for i in 0..8 {
        input[i] = (bytes >> (8 * i)) as! u8;
    }
    let result = silly::read_body(reader, input[..offered], output, 8);
    let count = min(offered, length - already);
    if result.consumed != count || result.produced != count ||
    reader.decoded_bytes != already + count || reader.remaining != length - already - count {
        return false;
    }
    for i in 0..count {
        if output[i] != input[i] {
            return false;
        }
    }
    let expected = if already + count == length {
        silly::BodyStatus.Complete
    } else {
        silly::BodyStatus.NeedInput
    };
    return reader.framing == silly::BodyFraming.Fixed && result.status == expected && reader.status == expected &&
    reader.phase == (if expected == silly::BodyStatus.Complete {
            silly::BodyPhase.Done
        } else {
            silly::BodyPhase.Data
        });
}

fn main() {
}
