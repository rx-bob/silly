namespace proxy_trailer_metadata_test;

import client from "../../../../packages/client";
import silly from "../../../../";

import std;

import client.proxy_metadata;
import client.response;

fn inspected_unannounced_names() {
    var head = silly_client::parse_client_response(
        "HTTP/1.1 200 OK\r\nConnection: X-Hop, close\r\n\r\n", 200);
    assert(head.ok);
    assert(head.ready);
    let tail = silly_client::parse_client_trailers(
        "X-Visible: yes\r\nX-Hop: secret\r\n\r\n");
    assert(tail.ok);
    assert(tail.ready);
    assert(tail.fields.len == 2);
    var names = silly_client::ForwardHeaders {
    };
    assert(silly_client::append_available_trailer_names(names, tail, head) == silly_client::ClientError.None);
    assert(names.fields.len == 1);
    assert(silly_client::forward_header(names, 0).name == "X-Visible");
}
