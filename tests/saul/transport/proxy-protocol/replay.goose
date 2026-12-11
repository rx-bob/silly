import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import os;
import std;

import subject;
import tls.tls;

let CLIENT_HELLO: u8[163] = [
    0x16, 0x03, 0x01, 0x00, 0x9e, 0x01, 0x00, 0x00, 0x9a, 0x03, 0x03, 0x36, 0x19, 0x49, 0x2e, 0x13,
    0x8c, 0x39, 0xf0, 0xeb, 0xaf, 0x71, 0x5a, 0x9c, 0x8c, 0x11, 0x20, 0xa9, 0xbc, 0x02, 0xd7, 0x7d,
    0xd6, 0xed, 0xa8, 0x22, 0x50, 0xe3, 0xdc, 0x9b, 0xaa, 0x71, 0x83, 0x00, 0x00, 0x1c, 0xc0, 0x2c,
    0xc0, 0x30, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x24, 0xc0, 0x28, 0xc0, 0x23,
    0xc0, 0x27, 0x00, 0x9f, 0x00, 0x9e, 0x00, 0x6b, 0x00, 0x67, 0x01, 0x00, 0x00, 0x55, 0xff, 0x01,
    0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x0c, 0x00, 0x0a, 0x00,
    0x1d, 0x00, 0x17, 0x00, 0x1e, 0x00, 0x18, 0x00, 0x19, 0x00, 0x23, 0x00, 0x00, 0x00, 0x16, 0x00,
    0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x2a, 0x00, 0x28, 0x04, 0x03, 0x05, 0x03, 0x06,
    0x03, 0x08, 0x07, 0x08, 0x08, 0x08, 0x09, 0x08, 0x0a, 0x08, 0x0b, 0x08, 0x04, 0x08, 0x05, 0x08,
    0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x03, 0x03, 0x03, 0x01, 0x03, 0x02, 0x04, 0x02, 0x05,
    0x02, 0x06, 0x02,
];

fn build_v2_unix_header() -> u8[>..] {
    var v2_unix: u8[>..] = [];
    let sig: u8[12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
    v2_unix.append(sig);
    v2_unix.push(0x21);
    v2_unix.push(0x31);
    v2_unix.push(0x00);
    v2_unix.push(216);
    let src_sock = "/tmp/saul-client.sock";
    for i in 108 {
        v2_unix.push(if i < src_sock.len {
                src_sock[i]
            } else {
                0
            });
    }
    for i in 108 {
        v2_unix.push(0);
    }
    return v2_unix;
}

fn trace_tls_and_error_cases(data: u8[>..]&, ctx_handle: i64) {
    var pipelined_tls: u8[>..] = [];
    pipelined_tls.append("PROXY TCP4 203.0.113.11 127.0.0.1 6666 443\r\n");
    pipelined_tls.append(CLIENT_HELLO);
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "proxy_v1_tls",
            proxy_enabled: true,
            tls_ctx: ctx_handle,
            wire_bytes: pipelined_tls,
            expect_outcome: 1,
            expected_asserted: 2,
            has_trailing: true,
        });
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "proxy_v2_unix",
            proxy_enabled: true,
            tls_ctx: 0,
            wire_bytes: build_v2_unix_header(),
            expect_outcome: 1,
            expected_asserted: 3,
            has_trailing: false,
        });
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "fail_closed",
            proxy_enabled: true,
            tls_ctx: ctx_handle,
            wire_bytes: "GET / HTTP/1.1\r\n\r\n",
            expect_outcome: 2,
            expected_asserted: 0,
            has_trailing: false,
        });
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "eof_closed",
            proxy_enabled: true,
            tls_ctx: 0,
            wire_bytes: "",
            expect_outcome: 3,
            expected_asserted: 0,
            has_trailing: false,
        });
}

fn trace_all_cases(ctx_handle: i64) -> u8[>..] {
    var data: u8[>..] = [];
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "disabled_off",
            proxy_enabled: false,
            tls_ctx: 0,
            wire_bytes: "",
            expect_outcome: 0,
            expected_asserted: 0,
            has_trailing: false,
        });
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "disabled_off_tls",
            proxy_enabled: false,
            tls_ctx: ctx_handle,
            wire_bytes: "",
            expect_outcome: 0,
            expected_asserted: 0,
            has_trailing: false,
        });
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "proxy_v1",
            proxy_enabled: true,
            tls_ctx: 0,
            wire_bytes: "PROXY TCP4 203.0.113.10 127.0.0.1 5555 80\r\n",
            expect_outcome: 1,
            expected_asserted: 2,
            has_trailing: false,
        });
    proxy_protocol_subject::trace_case(data, proxy_protocol_subject::TraceCase {
            label: "proxy_local",
            proxy_enabled: true,
            tls_ctx: 0,
            wire_bytes: "PROXY UNKNOWN\r\n",
            expect_outcome: 4,
            expected_asserted: 1,
            has_trailing: false,
        });
    trace_tls_and_error_cases(data, ctx_handle);
    return data;
}

fn run_controls<B>(bundle: B, base_spec: observations::ReplaySpec, data: const u8[:]) {
    let _ = observations::replay_observations(bundle, base_spec, data, true);
    let c2_spec = observations::ReplaySpec {
        machine: "ProxyProtocol",
        contract: "transport/proxy-protocol/ProxyProtocol",
        control_label: "proxy_v1",
        control_field: "actual_peer",
        control_expected: "1",
        control_replacement: "2",
        control_name: "actual_peer_clobbered_rejected",
    };
    let _ = observations::replay_observations(bundle, c2_spec, data, true);
    let c3_spec = observations::ReplaySpec {
        machine: "ProxyProtocol",
        contract: "transport/proxy-protocol/ProxyProtocol",
        control_label: "disabled_off",
        control_field: "proxy_parsed",
        control_expected: "false",
        control_replacement: "true",
        control_name: "disabled_proxy_parse_rejected",
    };
    let _ = observations::replay_observations(bundle, c3_spec, data, true);
}

fn::main() {
    let cert = "-----BEGIN CERTIFICATE-----\nMIICAzCCAagCCQC0uYjV8z0iqTAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDAR0ZXN0\nMB4XDTI2MTIwNTIyMzIzN1oXDTI2MTIwNjIyMzIzN1owDzENMAsGA1UEAwwEdGVz\ndDCCAUswggEDBgcqhkjOPQIBMIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAA\nAAAAAAAAAAAAAP///////////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP//\n/////////////AQgWsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDE\nnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPSh\nOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAA\nAP//////////vOb6racXnoTzucrC/GMlUQIBAQNCAATkjGx6lLsrqOC/ut24EYTv\nbKbjepQvKuWSWZKp3foghVAiYGj6Utg8em7fIegDfv8XJcgfJ1KGuSmRYR1M8ker\nMAoGCCqGSM49BAMCA0kAMEYCIQCpDHlrxV8zjetsYT0prqWMLBBfjIl5Sn9hCkA6\nicFyhgIhAK++b58hC2U56Vk/YpgQb2x8Z1snKrdzsIVUaqqY5BwA\n-----END CERTIFICATE-----\n";
    let key = "-----BEGIN PRIVATE KEY-----\nMIIBeQIBADCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAAB\nAAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA\n///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMV\nAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg\n9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8A\nAAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBBG0wawIBAQQgQk43d8+QZJGW\nv+c1e9MOxZzjYsvDi5vACao2iM0U+OqhRANCAATkjGx6lLsrqOC/ut24EYTvbKbj\nepQvKuWSWZKp3foghVAiYGj6Utg8em7fIegDfv8XJcgfJ1KGuSmRYR1M8ker\n-----END PRIVATE KEY-----\n";
    let cert_path = "/tmp/silly_saul_pp_cert.pem";
    let key_path = "/tmp/silly_saul_pp_key.pem";
    assert(write_file(cert_path, cert));
    assert(write_file(key_path, key));
    let ctx, err = silly_tls::prepare_with_policy(cert_path, key_path, silly_tls::Policy {
        });
    assert(err.field == silly_tls::PolicyField.None);

    let data = trace_all_cases(ctx.handle);
    let base_spec = observations::ReplaySpec {
        machine: "ProxyProtocol",
        contract: "transport/proxy-protocol/ProxyProtocol",
        control_label: "fail_closed",
        control_field: "tls_started",
        control_expected: "false",
        control_replacement: "true",
        control_name: "fail_closed_tls_leak_rejected",
    };
    let bundle = observations::open_bundle(base_spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, base_spec, data, false);
    assert(count > 0);
    run_controls(bundle, base_spec, data);

    silly_tls::free_context(ctx);
    assert(delete_file(cert_path));
    assert(delete_file(key_path));
    print("ProxyProtocol production replay passed ", count, " rows");
}
