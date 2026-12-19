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

fn test_invalid_cert_rejected() {
    let p = silly_quic_dispatch::quic_provider_open("/nonexistent/cert.pem", "/nonexistent/key.pem", 16);
    assert_true(!silly_quic_dispatch::quic_provider_is_valid(p), "invalid cert should fail");
    let p2 = silly_quic_dispatch::quic_provider_close(p);
    assert_true(!silly_quic_dispatch::quic_provider_is_valid(p2), "closed provider should be invalid");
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

    let sid = silly_quic_dispatch::quic_provider_open_uni_stream(p, conn_id);
    assert_true(sid >= 0, "open_uni_stream should succeed");
    let shut = silly_quic_dispatch::quic_provider_shutdown_stream(p, conn_id, sid, 0);
    assert_true(shut == 0, "shutdown_stream should succeed");

    let cn = silly_quic_dispatch::quic_provider_close_conn(p, conn_id, 0, out_pkt);
    assert_true(cn >= 0, "close_conn should succeed");
    assert_true(silly_quic_dispatch::quic_provider_conn_count(p) == 0, "conn_count should be 0 after close");
    let cev = silly_quic_dispatch::quic_provider_poll_event(p, ev_buf, ev_meta);
    assert_true(cev == silly_quic_dispatch::QUIC_EV_CONN_CLOSE, "expected QUIC_EV_CONN_CLOSE");

    silly_quic_dispatch::quic_provider_close(p);
    silly_quic::udp_close(fd);
}

fn::main() {
    handshake_test::test_invalid_cert_rejected();
    handshake_test::test_live_handshake_and_events();
    print("handshake_test: PASS\n");
}
