import quill from "../../../../vendors/quill";
import silly from "../../../..";

export fn body_and_head(byte: u8) {
    var reader = silly::new_body_reader(silly::BodyFraming.Chunked, 0, silly::BodyLimits {
        });
    var input: u8[1] = [byte];
    var output: u8[1] = [0];
    silly::read_body(reader, input, output, 1);
    silly::finish_body(reader);
    var head = silly::HeadScan {
    };
    silly::scan_head(head, input, silly::Limits {
        });
    silly::finish_head(head);
}

fn main() {
}
