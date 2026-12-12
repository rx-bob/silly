namespace h2_connect_settings_test;

import quill from "../../vendors/quill";
import silly from "../..";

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

fn test_initial_settings_toggle() {
    var default_limits = silly::Http2Limits {
    };
    assert(!default_limits.enable_connect_protocol);

    var baseline = silly::H2ConnectionState {
        limits: default_limits,
        ..
    };
    silly::h2_queue_initial_settings(baseline);
    assert(baseline.control_count == 1);
    let base_frame .= baseline.controls[0];
    assert(base_frame.kind == 4);
    assert(base_frame.flags == 0);
    assert(base_frame.stream_id == 0);
    assert(base_frame.bytes.len == 18);
    assert(base_frame.bytes[0] == 0 && base_frame.bytes[1] == 3);
    assert(base_frame.bytes[6] == 0 && base_frame.bytes[7] == 6);
    assert(base_frame.bytes[12] == 0 && base_frame.bytes[13] == 4);

    var connect_limits = silly::Http2Limits {
        enable_connect_protocol: true,
        ..
    };

    var h2_session = silly::H2ConnectionState {
        limits: connect_limits,
        ..
    };
    silly::h2_queue_initial_settings(h2_session);
    assert(h2_session.control_count == 1);
    let h2_frame .= h2_session.controls[0];
    assert(h2_frame.kind == 4);
    assert(h2_frame.bytes.len == 24);
    assert(h2_frame.bytes[..18] == base_frame.bytes[..18]);
    assert(h2_frame.bytes[18] == 0 && h2_frame.bytes[19] == 8);
    assert(h2_frame.bytes[20] == 0 && h2_frame.bytes[21] == 0
        && h2_frame.bytes[22] == 0 && h2_frame.bytes[23] == 1);

    var h2c_conn = silly::Connection {
        http2_limits: connect_limits,
        generation: 1,
        slot: 0,
        ..
    };
    var h2c_session = silly::H2ConnectionState {
        ..
    };
    silly::h2c_init_session(h2c_session, h2c_conn, http2_wire::ConnectionSettings {
        });
    silly::h2_queue_initial_settings(h2c_session);
    assert(h2c_session.control_count == 1);
    let h2c_frame .= h2c_session.controls[0];
    assert(h2c_frame.bytes.len == 24);
    assert(h2c_frame.bytes[18..24] == "\x00\x08\x00\x00\x00\x01");
}

fn test_pseudo_header_matrix() {
    // 1. Classic CONNECT (without :protocol) works regardless of enable_connect_protocol.
    var classic = hpack::HpackFields {
    };
    h2_connect_settings_test::add(classic, ":method", "CONNECT");
    h2_connect_settings_test::add(classic, ":authority", "backend.internal:443");
    let classic_off = silly::h2_request_head(classic, false);
    assert(classic_off.parsed.result == silly::HeadResult.Complete);
    assert(classic_off.parsed.target_form == silly::TargetForm.Authority);
    assert(classic_off.parsed.target == "backend.internal:443");
    assert(classic_off.protocol == "");

    let classic_on = silly::h2_request_head(classic, true);
    assert(classic_on.parsed.result == silly::HeadResult.Complete);
    assert(classic_on.parsed.target_form == silly::TargetForm.Authority);

    // 2. Classic CONNECT carrying :path without :protocol fails with PROTOCOL_ERROR.
    var classic_with_path = hpack::HpackFields {
    };
    h2_connect_settings_test::add(classic_with_path, ":method", "CONNECT");
    h2_connect_settings_test::add(classic_with_path, ":authority", "backend.internal:443");
    h2_connect_settings_test::add(classic_with_path, ":path", "/ws");
    assert(silly::h2_request_head(classic_with_path, false).parsed.result != silly::HeadResult.Complete);
    assert(silly::h2_request_head(classic_with_path, true).parsed.result != silly::HeadResult.Complete);

    // 3. Classic CONNECT carrying :scheme without :protocol fails with PROTOCOL_ERROR.
    var classic_with_scheme = hpack::HpackFields {
    };
    h2_connect_settings_test::add(classic_with_scheme, ":method", "CONNECT");
    h2_connect_settings_test::add(classic_with_scheme, ":scheme", "https");
    h2_connect_settings_test::add(classic_with_scheme, ":authority", "backend.internal:443");
    assert(silly::h2_request_head(classic_with_scheme, true).parsed.result != silly::HeadResult.Complete);

    // 4. Classic CONNECT without port in :authority fails.
    var classic_no_port = hpack::HpackFields {
    };
    h2_connect_settings_test::add(classic_no_port, ":method", "CONNECT");
    h2_connect_settings_test::add(classic_no_port, ":authority", "backend.internal");
    assert(silly::h2_request_head(classic_no_port, true).parsed.result != silly::HeadResult.Complete);

    // 5. Extended CONNECT rejected when enable_connect_protocol == false.
    var ext_ws = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_ws, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_ws, ":protocol", "websocket");
    h2_connect_settings_test::add(ext_ws, ":scheme", "https");
    h2_connect_settings_test::add(ext_ws, ":authority", "example.com");
    h2_connect_settings_test::add(ext_ws, ":path", "/ws");
    assert(silly::h2_request_head(ext_ws, false).parsed.result != silly::HeadResult.Complete);

    // 6. Extended CONNECT accepted when enable_connect_protocol == true.
    let ext_ok = silly::h2_request_head(ext_ws, true);
    assert(ext_ok.parsed.result == silly::HeadResult.Complete);
    assert(ext_ok.parsed.method == "CONNECT");
    assert(ext_ok.parsed.target_form == silly::TargetForm.Origin);
    assert(ext_ok.parsed.target_scheme == silly::TargetScheme.Https);
    assert(ext_ok.parsed.authority == "example.com");
    assert(ext_ok.parsed.target == "/ws");
    assert(ext_ok.protocol == "websocket");

    // 7. Extended CONNECT missing :scheme fails.
    var ext_no_scheme = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_no_scheme, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_no_scheme, ":protocol", "websocket");
    h2_connect_settings_test::add(ext_no_scheme, ":authority", "example.com");
    h2_connect_settings_test::add(ext_no_scheme, ":path", "/ws");
    assert(silly::h2_request_head(ext_no_scheme, true).parsed.result != silly::HeadResult.Complete);

    // 8. Extended CONNECT missing :path fails.
    var ext_no_path = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_no_path, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_no_path, ":protocol", "websocket");
    h2_connect_settings_test::add(ext_no_path, ":scheme", "https");
    h2_connect_settings_test::add(ext_no_path, ":authority", "example.com");
    assert(silly::h2_request_head(ext_no_path, true).parsed.result != silly::HeadResult.Complete);

    // 9. Extended CONNECT missing :authority fails even if host header is present.
    var ext_no_auth = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_no_auth, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_no_auth, ":protocol", "websocket");
    h2_connect_settings_test::add(ext_no_auth, ":scheme", "https");
    h2_connect_settings_test::add(ext_no_auth, ":path", "/ws");
    h2_connect_settings_test::add(ext_no_auth, "host", "example.com");
    assert(silly::h2_request_head(ext_no_auth, true).parsed.result != silly::HeadResult.Complete);

    // 10. Extended CONNECT with empty or invalid :protocol fails.
    var ext_empty_proto = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_empty_proto, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_empty_proto, ":protocol", "");
    h2_connect_settings_test::add(ext_empty_proto, ":scheme", "https");
    h2_connect_settings_test::add(ext_empty_proto, ":authority", "example.com");
    h2_connect_settings_test::add(ext_empty_proto, ":path", "/ws");
    assert(silly::h2_request_head(ext_empty_proto, true).parsed.result != silly::HeadResult.Complete);

    var ext_bad_proto = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_bad_proto, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_bad_proto, ":protocol", "bad proto");
    h2_connect_settings_test::add(ext_bad_proto, ":scheme", "https");
    h2_connect_settings_test::add(ext_bad_proto, ":authority", "example.com");
    h2_connect_settings_test::add(ext_bad_proto, ":path", "/ws");
    assert(silly::h2_request_head(ext_bad_proto, true).parsed.result != silly::HeadResult.Complete);

    // 11. Non-CONNECT request carrying :protocol fails even when enable_connect_protocol == true.
    var get_with_proto = hpack::HpackFields {
    };
    h2_connect_settings_test::add(get_with_proto, ":method", "GET");
    h2_connect_settings_test::add(get_with_proto, ":protocol", "websocket");
    h2_connect_settings_test::add(get_with_proto, ":scheme", "https");
    h2_connect_settings_test::add(get_with_proto, ":authority", "example.com");
    h2_connect_settings_test::add(get_with_proto, ":path", "/ws");
    assert(silly::h2_request_head(get_with_proto, true).parsed.result != silly::HeadResult.Complete);
}

fn test_prepare_request_no_unconditional_501() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    silly::get(router, "/ws", 1);
    var driver = silly::prepare(router);
    let options = silly::ServerOptions {
    };

    var ext_ws = hpack::HpackFields {
    };
    h2_connect_settings_test::add(ext_ws, ":method", "CONNECT");
    h2_connect_settings_test::add(ext_ws, ":protocol", "websocket");
    h2_connect_settings_test::add(ext_ws, ":scheme", "https");
    h2_connect_settings_test::add(ext_ws, ":authority", "example.com");
    h2_connect_settings_test::add(ext_ws, ":path", "/ws");

    var conn_disabled = silly::Connection {
        http2_limits: silly::Http2Limits {
            enable_connect_protocol: false,
            ..
        },
        ..
    };
    var req_disabled = silly::H2RequestSlot {
        headers: ext_ws,
        ..
    };
    assert(!silly::h2_prepare_request(req_disabled, conn_disabled, options, driver));

    var conn_enabled = silly::Connection {
        http2_limits: silly::Http2Limits {
            enable_connect_protocol: true,
            ..
        },
        ..
    };
    var req_enabled = silly::H2RequestSlot {
        headers: ext_ws,
        ..
    };
    assert(silly::h2_prepare_request(req_enabled, conn_enabled, options, driver));
    assert(req_enabled.admission.status != 501);

    var classic = hpack::HpackFields {
    };
    h2_connect_settings_test::add(classic, ":method", "CONNECT");
    h2_connect_settings_test::add(classic, ":authority", "backend.internal:443");
    var req_classic = silly::H2RequestSlot {
        headers: classic,
        ..
    };
    assert(silly::h2_prepare_request(req_classic, conn_enabled, options, driver));
    assert(req_classic.admission.status == 0);
    assert(req_classic.admission.route_result == silly::RouteMatchResult.MethodNotAllowed);
}

fn::main() {
    h2_connect_settings_test::test_initial_settings_toggle();
    h2_connect_settings_test::test_pseudo_header_matrix();
    h2_connect_settings_test::test_prepare_request_no_unconditional_501();
}
