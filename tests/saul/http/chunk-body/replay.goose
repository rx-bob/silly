namespace chunk_body_replay;

import.subject;

fn main() {
    assert(chunk_body_binding::complete("0\r\n\r\n", ""));
    assert(chunk_body_binding::complete("2;x=y\r\na\x00\r\n1\r\n\xff\r\n0\r\nX-T: yes\r\n\r\n", "a\x00\xff"));
    assert(chunk_body_binding::malformed("1\r\na!", 5));
    assert(chunk_body_binding::truncated("2\r\na", "a"));
}
