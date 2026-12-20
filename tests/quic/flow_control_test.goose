import quic from "../../packages/quic";

import quic.provider;
import quic.quic;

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

fn test_invalid_guards() {
    var v = silly_quic_provider::provider_create("/tmp/nonexistent.crt", "/tmp/nonexistent.key", 4);
    assert_true(!silly_quic_provider::provider_is_valid(v), "invalid cert should fail");
    assert_true(
        silly_quic_provider::provider_set_transport_params(v, 10, 65536, 262144, 5000) == -22,
        "null set_transport_params"
    );
    assert_true(
        silly_quic_provider::provider_extend_stream_credit(v, 1, 0, 1024, 1024) == -22,
        "null extend_stream_credit"
    );

    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    assert_true(silly_quic_provider::provider_conn_addrs(v, 1, peer, local) == -22, "null conn_addrs");
    assert_true(
        silly_quic::engine_set_transport_params(0, 10, 65536, 262144, 5000) == -22,
        "c null set_transport_params"
    );
    assert_true(
        silly_quic::engine_extend_stream_credit(0, 1, 0, 1024, 1024) == -22,
        "c null extend_stream_credit"
    );
    assert_true(silly_quic::engine_conn_addrs(0, 1, peer, local) == -22, "c null conn_addrs");

    var small: u8[4] = [0; 4];
    assert_true(silly_quic::engine_conn_addrs(0, 1, small, local) == -22, "small buf conn_addrs");

    var out_pkt: u8[1452] = [0; 1452];
    var out_meta: i64[2] = [0; 2];
    var empty_pkt: u8[0] = [];
    var small_meta: i64[1] = [0; 1];
    assert_true(
        silly_quic_provider::provider_write_stream_chunk(v, 1, 0, small, out_pkt, out_meta) == -22,
        "null provider_write_stream_chunk"
    );
    assert_true(
        silly_quic::engine_write_stream_chunk(0, 1, 0, small, out_pkt, out_meta) == -22,
        "null engine_write_stream_chunk"
    );
    assert_true(
        silly_quic::engine_write_stream_chunk(0, 1, 0, small, empty_pkt, out_meta) == -22,
        "empty out_pkt engine_write_stream_chunk"
    );
    assert_true(
        silly_quic::engine_write_stream_chunk(0, 1, 0, small, out_pkt, small_meta) == -22,
        "small out_meta engine_write_stream_chunk"
    );
}

fn flush_write_pkts(
    v: silly_quic_provider::QuicEngineVtable,
    fd: i64,
    conn_id: i64,
    peer: u8[:],
    local: u8[:],
) {
    var out_pkt: u8[1452] = [0; 1452];
    var k: i64 = 0;
    while k < 16 {
        let wn = silly_quic_provider::provider_write_pkt(v, conn_id, out_pkt);
        if wn <= 0 {
            break;
        }
        let _ = silly_quic::udp_send(fd, out_pkt[0..wn], peer, local);
        k = k + 1;
    }
}

fn verify_conn_open(v: silly_quic_provider::QuicEngineVtable, conn_id: i64) {
    var p_out: u8[20] = [0; 20];
    var l_out: u8[20] = [0; 20];
    assert_true(silly_quic_provider::provider_conn_addrs(v, conn_id, p_out, l_out) == 0, "conn_addrs");
    assert_true(p_out[0] == 4 && l_out[0] == 4, "conn_addrs IPv4");
    assert_true(l_out[4] == 127 && l_out[7] == 1, "conn_addrs loopback");
    assert_true(
        silly_quic_provider::provider_extend_stream_credit(v, conn_id, 0, 4096, 0) == 0,
        "extend stream-only"
    );
    assert_true(
        silly_quic_provider::provider_extend_stream_credit(v, conn_id, -1, 0, 4096) == 0,
        "extend conn-only"
    );
    assert_true(
        silly_quic_provider::provider_extend_stream_credit(v, conn_id, 0, 4096, 4096) == 0,
        "extend both"
    );
    assert_true(
        silly_quic_provider::provider_extend_stream_credit(v, 9999, 0, 4096, 4096) == -22,
        "extend unknown conn_id"
    );
    var out_pkt: u8[1452] = [0; 1452];
    var out_meta: i64[2] = [0; 2];
    var dummy: u8[4] = [0; 4];
    assert_true(
        silly_quic_provider::provider_write_stream_chunk(v, 9999, 0, dummy, out_pkt, out_meta) == -22,
        "write_stream_chunk unknown conn_id"
    );
}

fn verify_stream_data_chunk(ev_buf: u8[:], dlen: i64) {
    assert_true(dlen > 0 && dlen <= 2048, "chunk size <= 2048");
    var j: i64 = 0;
    while j < dlen {
        assert_true(ev_buf[j] == 65, "payload byte == 'A'");
        j = j + 1;
    }
}

fn test_live_flow_control_and_chunking() {
    var addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(addr, 0);
    let fd = silly_quic::udp_open(addr);
    assert_true(fd >= 0, "udp_open should succeed");
    let port = silly_quic::udp_port(fd);
    assert_true(port > 0, "udp_port should be > 0");
    var v = silly_quic_provider::provider_create("/tmp/silly_quic_fc_cert.pem", "/tmp/silly_quic_fc_key.pem", 4);
    assert_true(silly_quic_provider::provider_is_valid(v), "valid cert should succeed");
    assert_true(
        silly_quic_provider::provider_set_transport_params(v, 42, 65536, 262144, 15000) == 0,
        "set_transport_params"
    );

    print("PORT=");
    print(port);
    var pkt: u8[2048] = [0; 2048];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var ev_buf: u8[2048] = [0; 2048];
    var ev_meta: i64[4] = [0; 4];
    var conn_id: i64 = 0;
    var req_stream_id: i64 = -1;
    var got_open = false;
    var stream_events: i64 = 0;
    var total_bytes: i64 = 0;
    var i: i64 = 0;

    while i < 5000 && total_bytes < 5000 {
        let n = silly_quic::udp_recv(fd, pkt, peer, local);
        if n > 0 {
            let cid = silly_quic_provider::provider_recv(v, pkt[0..n], peer, local);
            if cid > 0 {
                conn_id = cid;
            }
            if conn_id > 0 {
                flush_write_pkts(v, fd, conn_id, peer, local);
            }
        }
        var ev_t = silly_quic_provider::provider_poll_event(v, ev_buf, ev_meta);
        while ev_t != 0 {
            if ev_t == silly_quic::QUIC_EV_CONN_OPEN {
                got_open = true;
                verify_conn_open(v, conn_id);
            } else if ev_t == silly_quic::QUIC_EV_STREAM_DATA {
                req_stream_id = ev_meta[1];
                let dlen = ev_meta[2];
                verify_stream_data_chunk(ev_buf, dlen);
                stream_events = stream_events + 1;
                total_bytes = total_bytes + dlen;
            }
            ev_t = silly_quic_provider::provider_poll_event(v, ev_buf, ev_meta);
        }
        if n <= 0 {
            let _ = c_usleep(1000);
        }
        i = i + 1;
    }

    assert_true(got_open, "expected QUIC_EV_CONN_OPEN");
    assert_true(total_bytes >= 5000, "expected >= 5000 bytes");
    assert_true(stream_events >= 3, "expected >= 3 chunked events");
    assert_true(req_stream_id >= 0, "expected valid req_stream_id");

    verify_chunked_stream_write(v, fd, conn_id, req_stream_id, peer, local);

    let _ = silly_quic_provider::provider_destroy(v);
    let _ = silly_quic::udp_close(fd);
    print("flow_control_test: PASS\n");
}

fn verify_chunked_stream_write(
    v: silly_quic_provider::QuicEngineVtable,
    fd: i64,
    conn_id: i64,
    req_stream_id: i64,
    peer: u8[:],
    local: u8[:],
) {
    var pkt: u8[2048] = [0; 2048];
    var payload: u8[32768] = [66; 32768];
    var out_pkt: u8[1452] = [0; 1452];
    var chunk_meta: i64[2] = [0; 2];
    var sent: i64 = 0;
    var sum_datalen: i64 = 0;
    var pkt_count: i64 = 0;
    var spin: i64 = 0;
    while sent < 32768 && spin < 2000 {
        chunk_meta[0] = 1;
        chunk_meta[1] = 0;
        let wn = silly_quic_provider::provider_write_stream_chunk(
            v, conn_id, req_stream_id, payload[sent..32768], out_pkt, chunk_meta
        );
        if wn > 0 {
            let _ = silly_quic::udp_send(fd, out_pkt[0..wn], peer, local);
            pkt_count = pkt_count + 1;
        }
        if chunk_meta[0] > 0 {
            sent = sent + chunk_meta[0];
            sum_datalen = sum_datalen + chunk_meta[0];
        } else {
            let n2 = silly_quic::udp_recv(fd, pkt, peer, local);
            if n2 > 0 {
                let _ = silly_quic_provider::provider_recv(v, pkt[0..n2], peer, local);
                flush_write_pkts(v, fd, conn_id, peer, local);
            } else {
                let _ = c_usleep(500);
            }
        }
        spin = spin + 1;
    }
    flush_write_pkts(v, fd, conn_id, peer, local);
    assert_true(sum_datalen == 32768, "expected sum(datalen) == 32768");
    assert_true(pkt_count > 1, "expected multi-packet write");
}

fn main() {
    test_invalid_guards();
    test_live_flow_control_and_chunking();
}
