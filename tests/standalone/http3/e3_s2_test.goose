import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import cli.http3.conns;
import cli.http3.dispatch;
import cli.http3.runtime;
import quic.provider;
import silly.src.http3.session.admission;
import silly.src.http3.session.options;

fn test_idle_drain_timing() {
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let dummy_udp = silly_transport::wake_pair();
    assert(dummy_udp.status == silly_transport::IoStatus.Ready);
    let cfg = standalone::QuicLoopConfig {
        udp_fd: dummy_udp.reader.fd as i64,
        provider_handle: 0,
        stop_fd: wake.reader.fd as i64,
        policy: http3::Http3HandshakePolicy {
        },
        idle_timeout_ms: 5000,
        max_conns: 4,
        flow: http3::H3FlowLimits {
        },
        conn_quota: 4,
        graceful_shutdown_timeout_ms: 1000,
        worker_idx: 0,
    };
    let t0 = silly_transport::monotonic_ms().count;
    let th = thread_spawn(standalone::quic_runtime_loop, cfg);
    let _ = silly_transport::close(wake.writer);
    let joined = thread_wait(th);
    let elapsed_ms = silly_transport::monotonic_ms().count - t0;
    let _ = silly_transport::close(wake.reader);
    let _ = silly_transport::close(dummy_udp.reader);
    let _ = silly_transport::close(dummy_udp.writer);
    assert(joined);
    assert(elapsed_ms < 200);
}

fn test_active_stream_drain_and_timeout() {
    var table = standalone::H3ConnTable {
    };
    standalone::h3_conn_table_init(table, 2);
    let h3_cfg = http3::default_http3_listener_config();
    var out_pkt: u8[2048] = [0; 2048];
    let io = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 42,
    };
    let s = standalone::h3_conn_table_open(table, io, h3_cfg, 1000, out_pkt);
    assert(s >= 0);
    table.slots[s].conn.active = 1;
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    let target = standalone::H3DispatchTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        peer: peer,
        local: local,
        out_pkt: out_pkt,
    };
    // Before deadline: active stream keeps slot open.
    assert(!standalone::quic_drain_step(table, target, 1500, 2000, true));
    assert(table.active_count == 1);
    // At/after deadline: force-closes remaining connection.
    assert(standalone::quic_drain_step(table, target, 2000, 2000, true));
    assert(table.active_count == 0);
}

fn test_worker_reservation_and_mac_fallback() {
    let mac_res = http3::h3_compute_worker_reservation(128, 32, 4, false);
    assert(mac_res.tcp_max_conns == 128);
    assert(mac_res.quic_conn_cap == 32);
    assert(mac_res.effective_workers == 1);
    assert(http3::h3_worker_conn_quota(0, mac_res.effective_workers, mac_res.quic_conn_cap) == 32);

    let linux_res = http3::h3_compute_worker_reservation(128, 10, 4, true);
    assert(linux_res.tcp_max_conns == 128);
    assert(linux_res.effective_workers == 4);
    var total: i64 = 0;
    for i in linux_res.effective_workers {
        total = total + http3::h3_worker_conn_quota(i, linux_res.effective_workers, linux_res.quic_conn_cap);
    }
    assert(total == 10);
}

fn main() {
    test_idle_drain_timing();
    test_active_stream_drain_and_timeout();
    test_worker_reservation_and_mac_fallback();
}
