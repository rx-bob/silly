import quill from "../../../../vendors/quill";
import silly from "../../../..";

export fn chunk_separator(byte: u8, after_cr: bool) -> bool {
    var reader = silly::new_body_reader(silly::BodyFraming.Chunked, 0, silly::BodyLimits {
        });
    reader.phase = if after_cr {
        silly::BodyPhase.DataLF
    } else {
        silly::BodyPhase.DataCR
    };
    var input: u8[1] = [byte];
    var output: u8[1] = [42];
    let result = silly::read_body(reader, input, output, 1);
    let valid = byte == (if after_cr {
            '\n'
        } else {
            '\r'
        });
    let expected = if valid {
        silly::BodyStatus.NeedInput
    } else {
        silly::BodyStatus.BadFraming
    };
    let next = if after_cr {
        silly::BodyPhase.Size
    } else {
        silly::BodyPhase.DataLF
    };
    return result.status == expected && reader.status == expected && result.consumed == 1 &&
    result.produced == 0 && output[0] == 42 && reader.decoded_bytes == 0 &&
    reader.overhead_bytes == 1 && (!valid || reader.phase == next);
}

export fn chunk_terminator(byte: u8, tail: u8) -> bool {
    var reader = silly::new_body_reader(silly::BodyFraming.Chunked, 0, silly::BodyLimits {
        });
    reader.phase = silly::BodyPhase.Trailer;
    reader.pending_cr = true;
    reader.line_bytes = 1;
    reader.trailer_bytes = 1;
    reader.overhead_bytes = 4;
    reader.chunk_count = 1;
    var input: u8[2] = [byte, tail];
    var output: u8[1] = [42];
    let result = silly::read_body(reader, input, output, 2);
    let expected = if byte == '\n' {
        silly::BodyStatus.Complete
    } else {
        silly::BodyStatus.BadFraming
    };
    return result.status == expected && reader.status == expected && result.consumed == 1 &&
    result.produced == 0 && output[0] == 42 && reader.overhead_bytes == 5;
}

export fn head_terminator(byte: u8, tail: u8) -> bool {
    var input: u8[19] = [0; 19];
    let prefix = "GET / HTTP/1.0\r\n\r";
    for i in prefix.len {
        input[i] = prefix[i];
    }
    input[17] = byte;
    input[18] = tail;
    var scan = silly::HeadScan {
        checked_bytes: 17,
        line_start: 16,
        request_line_end: 14,
        header_section_start: 16,
        pending_cr: true,
        ..
    };
    let status = silly::scan_head(scan, input, silly::Limits {
        });
    let valid = byte == '\n';
    let expected = if valid {
        silly::HeadResult.Complete
    } else {
        silly::HeadResult.BadRequest
    };
    return status == expected && scan.checked_bytes == 18 && scan.head_bytes == (if valid {
            18
        } else {
            0
        }) &&
    silly::scan_head(scan, input, silly::Limits {
        }) == expected && scan.checked_bytes == 18;
}

fn main() {
}
