namespace framing_fields_replay;

import silly from "../../../..";

import.subject;

fn main() {
    let conflict = "Content-Length: 3\r\nContent-Length: 4\r\n";
    let mixed = "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n";
    let bad = silly::HeadResult.BadRequest;
    let unsupported = silly::HeadResult.UnsupportedTransferCoding;
    assert(framing_fields_binding::fixed("003", 3));
    assert(framing_fields_binding::fixed("3, 3", 3));
    assert(framing_fields_binding::chunked("chunked"));
    assert(framing_fields_binding::rejected(conflict, bad));
    assert(framing_fields_binding::rejected(mixed, bad));
    assert(framing_fields_binding::rejected("Content-Length: 3x\r\n", silly::HeadResult.BadRequest));
    assert(framing_fields_binding::rejected("Transfer-Encoding: gzip\r\n", unsupported));
}
