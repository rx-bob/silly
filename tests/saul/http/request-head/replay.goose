namespace request_head_replay;

import silly from "../../../../";

import.subject;

fn main() {
    assert(request_head_binding::is_bad(request_head_binding::RequestInput {
            http11: true,
            hosts: 0,
            fixed: false,
            length: 0,
            chunked: false,
        }));
    assert(request_head_binding::is_bad(request_head_binding::RequestInput {
            http11: true,
            hosts: 2,
            fixed: false,
            length: 0,
            chunked: false,
        }));
    assert(request_head_binding::is_bad(request_head_binding::RequestInput {
            http11: true,
            hosts: 1,
            fixed: true,
            length: 3,
            chunked: true,
        }));
    assert(request_head_binding::is_bad(request_head_binding::RequestInput {
            http11: false,
            hosts: 1,
            fixed: false,
            length: 0,
            chunked: true,
        }));
    assert(request_head_binding::is_decision(request_head_binding::RequestInput {
            http11: true,
            hosts: 1,
            fixed: true,
            length: 3,
            chunked: false,
        }, silly::BodyFraming.Fixed, 3));
    assert(request_head_binding::is_decision(request_head_binding::RequestInput {
            http11: true,
            hosts: 1,
            fixed: false,
            length: 0,
            chunked: true,
        }, silly::BodyFraming.Chunked, 0));
    assert(request_head_binding::is_decision(request_head_binding::RequestInput {
            http11: false,
            hosts: 0,
            fixed: false,
            length: 0,
            chunked: false,
        }, silly::BodyFraming.None, 0));
}
