namespace handshake_test;

import quic from "../../packages/quic";
import quill from "../../vendors/quill";
import silly from "../..";

import quic.provider;
import quic.quic;
import silly.src.transport.quic_dispatch;

extern fn c_usleep(usec: u32) -> i32 = "usleep";

fn assert_true(cond: bool, msg: const u8[:]) {
    if !cond {
        print("FAIL: ");
        print(msg);
        print("\n");
        var z = 0;
        let x = 1 / z;
    }
}

fn nul_field_equals(buf: const u8[:], total_len: i64, field_idx: i64, expected: const u8[:]) -> bool {
    var idx = 0;
    var pos = 0;
    while pos < total_len && idx < field_idx {
        if buf[pos] == 0 {
            idx = idx + 1;
        }
        pos = pos + 1;
    }
    if idx != field_idx {
        return false;
    }
    var end = pos;
    while end < total_len && buf[end] != 0 {
        end = end + 1;
    }
    if (end - pos) != expected.len {
        return false;
    }
    var k = 0;
    while k < expected.len {
        if buf[pos + k] != expected[k] {
            return false;
        }
        k = k + 1;
    }
    return true;
}

fn test_invalid_cert_rejected() {
    let p = silly_quic_dispatch::quic_provider_open("/nonexistent/cert.pem", "/nonexistent/key.pem", 16);
    assert_true(!silly_quic_dispatch::quic_provider_is_valid(p), "invalid cert should fail");
    let p2 = silly_quic_dispatch::quic_provider_close(p);
    assert_true(!silly_quic_dispatch::quic_provider_is_valid(p2), "closed provider should be invalid");
}

fn wait_for_live_handshake(fd: i64, p: silly_quic_dispatch::QuicProvider) -> i64 {
    var pkt: u8[2048] = [0; 2048];
    var out_pkt: u8[1452] = [0; 1452];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var ev_buf: u8[2048] = [0; 2048];
    var ev_meta: i64[4] = [0; 4];

    var got_open = false;
    var conn_id: i64 = 0;
    var i = 0;
    while i < 5000 && !got_open {
        let n = silly_quic::udp_recv(fd, pkt, peer, local);
        if n > 0 {
            let cid = silly_quic_dispatch::quic_provider_recv(p, pkt[0..n], peer, local);
            if cid > 0 {
                conn_id = cid;
                var wn = silly_quic_dispatch::quic_provider_write_pkt(p, cid, out_pkt);
                while wn > 0 {
                    silly_quic::udp_send(fd, out_pkt[0..wn], peer, local);
                    wn = silly_quic_dispatch::quic_provider_write_pkt(p, cid, out_pkt);
                }
            }
            var ev = silly_quic_dispatch::quic_provider_poll_event(p, ev_buf, ev_meta);
            while ev > 0 {
                if ev == silly_quic_dispatch::QUIC_EV_CONN_OPEN {
                    got_open = true;
                }
                ev = silly_quic_dispatch::quic_provider_poll_event(p, ev_buf, ev_meta);
            }
        } else {
            c_usleep(1000);
        }
        i = i + 1;
    }
    assert_true(got_open, "expected QUIC_EV_CONN_OPEN from live handshake");
    assert_true(silly_quic_dispatch::quic_provider_conn_count(p) == 1, "conn_count should be 1");
    assert_true(silly_quic_dispatch::quic_provider_handle_expiry(p) >= 0, "active conn has expiry");
    return conn_id;
}

fn verify_provider_conn_telemetry(p: silly_quic_dispatch::QuicProvider, conn_id: i64) {
    var tel_i64: i64[16] = [0; 16];
    var tel_text: u8[512] = [0; 512];
    let bad_p = silly_quic_dispatch::quic_provider_open("/nonexistent/cert.pem", "/nonexistent/key.pem", 16);
    let bad_v = silly_quic_provider::QuicEngineVtable {
        handle: bad_p.handle
    };
    assert_true(
        silly_quic_provider::provider_conn_telemetry(bad_v, conn_id, tel_i64, tel_text) == -22,
        "invalid handle should return -22",
    );
    let good_v = silly_quic_provider::QuicEngineVtable {
        handle: p.handle
    };
    let tlen = silly_quic_provider::provider_conn_telemetry(good_v, conn_id, tel_i64, tel_text);
    assert_true(tlen > 0, "provider_conn_telemetry should succeed");
    assert_true(tel_i64[0] == 1, "negotiated_version should be 0x1");
    assert_true(tel_i64[10] > 0, "cwnd should be > 0");
    assert_true(
        handshake_test::nul_field_equals(tel_text, tlen, 0, "cubic"),
        "cc_name should be cubic",
    );
    assert_true(
        handshake_test::nul_field_equals(tel_text, tlen, 1, "TLSv1.3"),
        "ssl_protocol should be TLSv1.3",
    );
    assert_true(
        handshake_test::nul_field_equals(tel_text, tlen, 4, "h3"),
        "ssl_alpn should be h3",
    );
}

fn verify_stream_and_close(p: silly_quic_dispatch::QuicProvider, conn_id: i64) {
    var out_pkt: u8[1452] = [0; 1452];
    var ev_buf: u8[2048] = [0; 2048];
    var ev_meta: i64[4] = [0; 4];
    let good_v = silly_quic_provider::QuicEngineVtable {
        handle: p.handle
    };
    let sid = silly_quic_dispatch::quic_provider_open_uni_stream(p, conn_id);
    assert_true(sid >= 0, "open_uni_stream should succeed");
    let shut = silly_quic_dispatch::quic_provider_shutdown_stream(p, conn_id, sid, 0);
    assert_true(shut == 0, "shutdown_stream should succeed");

    let cn = silly_quic_dispatch::quic_provider_close_conn(p, conn_id, 0, out_pkt);
    assert_true(cn >= 0, "close_conn should succeed");
    assert_true(silly_quic_dispatch::quic_provider_conn_count(p) == 0, "conn_count should be 0 after close");
    var tel_i64: i64[16] = [0; 16];
    var tel_text: u8[512] = [0; 512];
    assert_true(
        silly_quic_provider::provider_conn_telemetry(good_v, conn_id, tel_i64, tel_text) == -22,
        "closed conn_id should return -22",
    );
    let cev = silly_quic_dispatch::quic_provider_poll_event(p, ev_buf, ev_meta);
    assert_true(cev == silly_quic_dispatch::QUIC_EV_CONN_CLOSE, "expected QUIC_EV_CONN_CLOSE");
}

fn test_live_handshake_and_events() {
    var addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(addr, 0);
    let fd = silly_quic::udp_open(addr);
    assert_true(fd >= 0, "udp_open should succeed");
    let port = silly_quic::udp_port(fd);
    assert_true(port > 0, "udp_port should be > 0");

    let p = silly_quic_dispatch::quic_provider_open("/tmp/silly_quic_e2s2_cert.pem", "/tmp/silly_quic_e2s2_key.pem", 1);
    assert_true(silly_quic_dispatch::quic_provider_is_valid(p), "valid cert should succeed");

    print("PORT=");
    print(port);
    print("\n");

    let conn_id = wait_for_live_handshake(fd, p);
    verify_provider_conn_telemetry(p, conn_id);
    verify_stream_and_close(p, conn_id);

    silly_quic_dispatch::quic_provider_close(p);
    silly_quic::udp_close(fd);
}

fn::main() {
    handshake_test::test_invalid_cert_rejected();
    handshake_test::test_live_handshake_and_events();
    print("handshake_test: PASS\n");
}
