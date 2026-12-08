namespace h2_upgrade_test;

import hpack from "../../../../src/http2/hpack";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

const HEAD_START = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nUpgrade: h2c\r\n";
const CONNECTION_FIELDS = "Connection: Upgrade, HTTP2-Settings, X-Remove\r\nX-Remove: omitted\r\n";

fn decode(value: u8[:], settings: http2_wire::ConnectionSettings&, fields: hpack::HpackFields&)
    -> silly::H2UpgradeResult {
    let head = str(HEAD_START, CONNECTION_FIELDS, "HTTP2-Settings: ", value, "\r\n\r\n");
    var headers: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(head, headers, silly::Limits {
        });
    assert(parsed.result == silly::HeadResult.Complete);
    return silly::h2c_decode_head(silly::H2UpgradeHead {
            parsed: parsed,
            fields: headers
        },
        settings, fields);
}

fn header_settings() {
    var settings = http2_wire::ConnectionSettings {
    };
    var fields = hpack::HpackFields {
    };
    assert(decode("AAQAAP__", settings, fields) == silly::H2UpgradeResult.Reserved);
    assert(settings.initial_window_size == 65535);
    assert(settings.peer_settings_ack_pending == 0);
    assert(fields.fields.len == 4);
    assert(silly::h2_request_head(fields).parsed.target == "/healthz");
    fields = hpack::HpackFields {
    };
    assert(decode("", settings, fields) == silly::H2UpgradeResult.Reserved);
    assert(settings.peer_settings_ack_pending == 0);
}

fn ordinary_rejection() {
    var settings = http2_wire::ConnectionSettings {
    };
    var fields = hpack::HpackFields {
    };
    assert(decode("not_base64", settings, fields) == silly::H2UpgradeResult.Invalid);
    assert(decode("\r\nHTTP2-Settings: ", settings, fields) == silly::H2UpgradeResult.Invalid);
    assert(settings.peer_settings_ack_pending == 0);
}

fn::main() {
    h2_upgrade_test::header_settings();
    h2_upgrade_test::ordinary_rejection();
}
