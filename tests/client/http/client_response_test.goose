namespace client_response_test;

import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../../";

import std;

import client.response;

fn normalized() {
    let raw = str("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Repeat: one\r\n",
        "x-repeat: two\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nContent-Length: 27\r\nTrailer: X-Trailer\r\nEmpty:\r\n\r\n");
    var original = silly_client::parse_client_response(raw, 200);
    assert(original.ok);
    assert(original.ready);
    assert(original.fields.len == 5);
    assert(!silly_client::get_header(original, "content-length").present);
    assert(!silly_client::get_header(original, "trailer").present);
    assert(silly_client::get_header(original, "content-type").value == "application/octet-stream");
    assert(silly_client::get_header(original, "empty").present);
    assert(silly_client::get_header(original, "empty").value.len == 0);
    assert(!silly_client::get_header(original, "missing").present);
    assert(!silly_client::get_header(original, "transfer-encoding").present);
    assert(silly_client::response_header(original, 1).value == "one");
    assert(silly_client::response_header(original, 2).value == "two");
    var decoded = silly_client::parse_client_response(raw, 200, true);
    assert(decoded.ok);
    assert(decoded.fields.len == 4);
    assert(!silly_client::get_header(decoded, "Content-Encoding").present);
    assert(!silly_client::get_header(decoded, "Content-Length").present);
    var head = silly_client::parse_client_response(raw, 200, true, true);
    assert(head.ok);
    assert(head.kind == silly_client::ResponseKind.Bodyless);
    assert(silly_client::get_header(head, "Content-Encoding").value == "gzip");
    assert(silly_client::get_header(head, "Content-Length").value == "27");
}

fn failures() {
    for raw in["", "HTTP/1.1 200 OK\r\nX: y\r\n", "HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
        "HTTP/1.1 200 OK\r\n Folded: x\r\n\r\n", "HTTP/1.1 200 OK\r\nX: a\0b\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nX-Trailer: ignored\r\n", "HTTP/1.1 201 Created\r\n\r\n"] {
        let head = silly_client::parse_client_response(raw, 200);
        assert(!head.ok);
        assert(head.error == silly_client::ClientError.Protocol);
    }
    var many: u8[>..] = [];
    many.append("HTTP/1.1 200 OK\r\n");
    for index in 129 {
        many.append("X: a\r\n");
    }
    many.append("\r\n");
    assert(silly_client::parse_client_response(many, 200).error == silly_client::ClientError.Limit);
    var huge: u8[>..] = [];
    for index in 16385 {
        huge.push('x');
    }
    assert(silly_client::parse_client_response(huge, 200).error == silly_client::ClientError.Limit);
}

fn classifications() {
    var redirect = silly_client::parse_client_response("HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n", 302);
    assert(redirect.ok);
    assert(redirect.kind == silly_client::ResponseKind.Redirect);
    assert(silly_client::get_header(redirect, "location").value == "/next");
    var cached = silly_client::parse_client_response("HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n",
        304, false, true);
    assert(cached.ok);
    assert(cached.kind == silly_client::ResponseKind.Bodyless);
    assert(silly_client::get_header(cached, "Content-Length").value == "99");
}

fn trailer_sections() {
    let parsed = silly_client::parse_client_trailers(
        "X-Repeat: one\r\nx-repeat: two\r\nEmpty:\r\nContent-Type: ignored\r\n\r\n");
    assert(parsed.ok);
    assert(parsed.ready);
    assert(parsed.fields.len == 3);
    assert(silly_client::trailer_header(parsed, 0).value == "one");
    assert(silly_client::trailer_header(parsed, 1).value == "two");
    assert(silly_client::get_trailer(parsed, "X-REPEAT").value == "one");
    assert(silly_client::get_trailer(parsed, "Empty").present);
    let empty = silly_client::parse_client_trailers("");
    assert(empty.ok);
    assert(empty.ready);
    assert(empty.fields.len == 0);
    let invalid = silly_client::parse_client_trailers("X-Good: value\r\nBad Name: value\r\n");
    assert(!invalid.ok);
    assert(invalid.error == silly_client::ClientError.Protocol);
    let prohibited = silly_client::parse_client_trailers("Content-Length: 1\r\n");
    assert(prohibited.ok);
    assert(prohibited.ready);
    assert(prohibited.fields.len == 0);
}

fn::main() {
    client_response_test::normalized();
    client_response_test::failures();
    client_response_test::classifications();
    client_response_test::trailer_sections();
    print("client final-header ownership and normalization passed");
}
