namespace h2_routes_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn add(fields: hpack::HpackFields&, name: u8[:], value: u8[:]) {
    let field = hpack::HpackField {
        name_offset: fields.bytes.len,
        name_length: name.len,
        value_offset: fields.bytes.len + name.len,
        value_length: value.len,
    };
    fields.fields.push(field);
    fields.bytes.append(name);
    fields.bytes.append(value);
}

fn::main() {
    var decoded = hpack::HpackFields {
    };
    h2_routes_test::add(decoded, ":method", "GET");
    h2_routes_test::add(decoded, ":scheme", "https");
    h2_routes_test::add(decoded, ":path", "/");
    h2_routes_test::add(decoded, ":authority", "example.com");
    h2_routes_test::add(decoded, "cookie", "a=1");
    h2_routes_test::add(decoded, "cookie", "b=2");
    let head = silly::h2_request_head(decoded);
    assert(head.parsed.result == silly::HeadResult.Complete);
    assert(head.parsed.host == "example.com");
    var cookie: u8[>..] = [];
    var fields: silly::HeaderView[>..] = [];
    silly::h2_request_views(decoded, head.parsed, cookie, fields);
    assert(fields.len == 2);
    assert(fields[1].value == "a=1; b=2");
}
