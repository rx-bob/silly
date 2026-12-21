import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn verify_request_telemetry(hooks: silly::HookState&, conn: silly::Connection&) {
    let parsed = silly::ParsedHead {
        target: "/items/42?a=1&b=2",
        head_bytes: 77,
    };
    var index: silly::HeaderIndexEntry[2] = [
        silly::HeaderIndexEntry {
            field_index: 0,
            source: silly::HeaderField {
                name_start: 0,
                name_bytes: 0,
                value_start: 0,
                value_bytes: 0
            },
        },
        silly::HeaderIndexEntry {
            field_index: 1,
            source: silly::HeaderField {
                name_start: 0,
                name_bytes: 0,
                value_start: 0,
                value_bytes: 0
            },
        },
    ];
    var headers: silly::HeaderView[2] = [
        silly::HeaderView {
            name: "Host",
            value: "alias.example.com"
        },
        silly::HeaderView {
            name: "X-Test",
            value: "abc"
        },
    ];

    silly::capture_http1_request_telemetry(hooks, conn, parsed, index, headers, "canonical.example.com");
    let t = hooks.access_telemetry[0];
    assert(t.local_addr[..t.local_addr_bytes] == "203.0.113.9");
    assert(t.local_port == 8443);
    assert(t.remote_port == 54321);
    assert(t.protocol[..t.protocol_bytes] == "HTTP/1.0");
    assert(t.host_name[..t.host_name_bytes] == "canonical.example.com");
    assert(t.url_path[..t.url_path_bytes] == "/items/42");
    assert(t.query[..t.query_bytes] == "?a=1&b=2");
    assert(t.request_header_bytes == 77);
    assert(t.request_header_count == 2);
    assert(t.request_header_text_bytes == 4 + 17 + 6 + 3);
    assert(t.request_body_bytes == 128);

    let parsed_no_q = silly::ParsedHead {
        target: "/items/42",
        head_bytes: 40,
    };
    conn.http_minor = 1;
    silly::capture_http1_request_telemetry(hooks, conn, parsed_no_q, index, headers, "canonical.example.com");
    let t2 = hooks.access_telemetry[0];
    assert(t2.protocol[..t2.protocol_bytes] == "HTTP/1.1");
    assert(t2.url_path[..t2.url_path_bytes] == "/items/42");
    assert(t2.query_bytes == 0);
}

fn verify_response_head_telemetry(hooks: silly::HookState&, conn: silly::Connection&) {
    var resp_fields: silly::HeaderField[>..] = [];
    var resp_header_bytes: u8[>..] = [];
    var resp_output: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::ServerOptions {
        }.limits,
        header_fields: resp_fields,
        header_bytes: resp_header_bytes,
        output: resp_output,
    };
    resp.status = 200;
    resp_header_bytes.append("Content-Typetext/plainX-Customok");
    resp_fields.push(silly::HeaderField {
        name_start: 0,
        name_bytes: 12,
        value_start: 12,
        value_bytes: 10
    });
    resp_fields.push(silly::HeaderField {
        name_start: 22,
        name_bytes: 8,
        value_start: 30,
        value_bytes: 2
    });
    silly::capture_http1_response_head_telemetry(hooks, conn, resp, 95);
    assert(hooks.access_telemetry[0].response_header_bytes == 95);
    assert(hooks.access_telemetry[0].response_header_count == 2);
    assert(hooks.access_telemetry[0].response_header_text_bytes == 12 + 10 + 8 + 2);
}

fn test_http1_request_and_response_telemetry() {
    var telemetry_slots: silly::AccessTelemetry[2] = [silly::AccessTelemetry {
    }, silly::AccessTelemetry {
    }];
    var hooks = silly::HookState {
        access_telemetry: telemetry_slots,
    };
    var conn = silly::Connection {
        client_addr: silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.ProxyV2,
            port: 54321,
            text: "198.51.100.7",
        },
        dst_addr: silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.ProxyLocal,
            port: 8443,
            text: "203.0.113.9",
        },
        request_generation: 3,
        slot: 0,
        received_bytes: 128,
        http_minor: 0,
    };
    conn.access_selection.fields = silly::ACCESS_CAP_LOCAL_ADDR
        | silly::ACCESS_CAP_PORTS
        | silly::ACCESS_CAP_HOST_NAME
        | silly::ACCESS_CAP_PROTOCOL
        | silly::ACCESS_CAP_URI_PARTS
        | silly::ACCESS_CAP_HDR_BYTES;

    verify_request_telemetry(hooks, conn);
    verify_response_head_telemetry(hooks, conn);
}

fn main() {
    test_http1_request_and_response_telemetry();
}
