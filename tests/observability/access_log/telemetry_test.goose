import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_true(cond: bool) {
    assert(cond);
}

fn test_capability_bitmask() {
    let bits: i64[34] = [
        silly::ACCESS_FIELD_H,
        silly::ACCESS_FIELD_L,
        silly::ACCESS_FIELD_U,
        silly::ACCESS_FIELD_T,
        silly::ACCESS_FIELD_R,
        silly::ACCESS_FIELD_S,
        silly::ACCESS_FIELD_B,
        silly::ACCESS_FIELD_REFERER,
        silly::ACCESS_FIELD_AGENT,
        silly::ACCESS_FIELD_M,
        silly::ACCESS_FIELD_V,
        silly::ACCESS_FIELD_DURATION,
        silly::ACCESS_FIELD_ERROR,
        silly::ACCESS_CAP_LOCAL_ADDR,
        silly::ACCESS_CAP_PORTS,
        silly::ACCESS_CAP_HOST_NAME,
        silly::ACCESS_CAP_PROTOCOL,
        silly::ACCESS_CAP_URI_PARTS,
        silly::ACCESS_CAP_TIME_FMT,
        silly::ACCESS_CAP_RESP_HEADERS,
        silly::ACCESS_CAP_ORIG_RESP,
        silly::ACCESS_CAP_ENV_VARS,
        silly::ACCESS_CAP_REQ_IDS,
        silly::ACCESS_CAP_HDR_BYTES,
        silly::ACCESS_CAP_TIMING,
        silly::ACCESS_CAP_TCP_INFO,
        silly::ACCESS_CAP_TLS,
        silly::ACCESS_CAP_TLS_ECH,
        silly::ACCESS_CAP_H2_PRIORITY,
        silly::ACCESS_CAP_EXT_PRIORITY,
        silly::ACCESS_CAP_QUIC,
        silly::ACCESS_CAP_PROXY_TIMING,
        silly::ACCESS_CAP_PROXY_BYTES,
        silly::ACCESS_CAP_PROXY_TLS,
    ];
    var seen: i64 = 0;
    for i in 0..34 {
        assert_true(bits[i] == (1 << i));
        assert_true((seen & bits[i]) == 0);
        seen = seen | bits[i];
    }

    let expected_proxy = silly::ACCESS_CAP_PROXY_TIMING | silly::ACCESS_CAP_PROXY_BYTES | silly::ACCESS_CAP_PROXY_TLS;
    assert_true(silly::ACCESS_CAP_PROXY_ANY == expected_proxy);

    let legacy_mask = silly::ACCESS_FIELD_H | silly::ACCESS_FIELD_L | silly::ACCESS_FIELD_U |
        silly::ACCESS_FIELD_T | silly::ACCESS_FIELD_R | silly::ACCESS_FIELD_S |
        silly::ACCESS_FIELD_B | silly::ACCESS_FIELD_REFERER | silly::ACCESS_FIELD_AGENT |
        silly::ACCESS_FIELD_M | silly::ACCESS_FIELD_V | silly::ACCESS_FIELD_DURATION |
        silly::ACCESS_FIELD_ERROR;
    assert_true((silly::ACCESS_CAP_ANY_TELEMETRY & legacy_mask) == 0);
    assert_true((silly::ACCESS_CAP_ANY_TELEMETRY | legacy_mask) == seen);
}

fn test_reset_access_telemetry() {
    let t = silly::AccessTelemetry {
    };
    t.capture_mask = silly::ACCESS_CAP_TIMING | silly::ACCESS_CAP_TLS;
    t.local_addr_bytes = 9;
    t.local_addr[0] = 49;
    t.local_port = 8080;
    t.remote_port = 51234;
    t.connection_id = 42;
    t.request_id = 7;
    t.orig_status = 200;
    t.orig_frozen = true;
    t.timing.accepted_us = 1000;
    t.timing.wall_us = 1700000000000000;
    t.tls.active = true;
    t.tls.cipher_bits = 256;
    t.h2.active = true;
    t.h2.stream_id = 3;
    t.h3.active = true;
    t.h3.stream_id = 4;
    t.proxy.active = true;
    t.proxy.total_time_us = 500;
    t.env.count = 2;
    t.env.used_bytes = 12;
    t.orig_resp_headers.count = 1;
    t.final_resp_headers.count = 3;

    silly::reset_access_telemetry(t);
    silly::reset_access_telemetry(t);

    assert_true(t.capture_mask == 0);
    assert_true(t.local_addr_bytes == 0);
    assert_true(t.local_addr[0] == 0);
    assert_true(t.local_port == -1);
    assert_true(t.remote_port == -1);
    assert_true(t.connection_id == -1);
    assert_true(t.request_id == -1);
    assert_true(t.orig_status == -1);
    assert_true(!t.orig_frozen);
    assert_true(t.timing.accepted_us == -1);
    assert_true(t.timing.wall_us == -1);
    assert_true(!t.tls.active);
    assert_true(t.tls.cipher_bits == -1);
    assert_true(!t.h2.active);
    assert_true(t.h2.stream_id == -1);
    assert_true(!t.h3.active);
    assert_true(t.h3.stream_id == -1);
    assert_true(!t.proxy.active);
    assert_true(t.proxy.total_time_us == -1);
    assert_true(t.env.count == 0);
    assert_true(t.env.used_bytes == 0);
    assert_true(t.orig_resp_headers.count == 0);
    assert_true(t.final_resp_headers.count == 0);
}

fn test_access_log_data_compat() {
    let d1 = silly::AccessLogData {
        peer: "127.0.0.1",
        status: 200,
    };
    assert_true(d1.telemetry == null);

    let t = silly::AccessTelemetry {
        connection_id: 99,
    };
    let d2 = silly::AccessLogData {
        peer: "127.0.0.1",
        status: 200,
        telemetry: t,
    };
    assert_true(d2.telemetry != null);
}

fn main() {
    test_capability_bitmask();
    test_reset_access_telemetry();
    test_access_log_data_compat();
}
