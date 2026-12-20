namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import os;
import std;

import http3.conns;
import http3.dispatch;
import http3.sched_runtime;
import http3.handshake;
import prepare;
import quic.provider;
import silly.src.http3.qpack.decoder;
import silly.src.http3.qpack.encoder;
import silly.src.http3.qpack.table;

struct QuicRuntime {
    active: bool = false,
    udp_fd: i64 = -1,
    provider: silly_quic_provider::QuicEngineVtable = silly_quic_provider::QuicEngineVtable {
        handle: 0,
    },
    port: i64 = 0,
}

fn quic_bind_address(prepared: PreparedSite&) -> u8[>..] {
    if prepared.has_address && prepared.address.len > 0 {
        return str(prepared.address, ":", prepared.port);
    }
    return str("0.0.0.0:", prepared.port);
}

fn fill_configured_v4(buf: u8[:], has_address: bool, address: const u8[:], port: u16) {
    for i in 20 {
        buf[i] = 0;
    }
    buf[1] = 2;
    buf[2] = ((port >> 8) & 0xff) as u8;
    buf[3] = (port & 0xff) as u8;
    if !has_address || address.len == 0 || address == "0.0.0.0" {
        return;
    }
    if address == "127.0.0.1" {
        silly_quic::fill_loopback_v4(buf, port);
        return;
    }
    var octets: u8[4] = [0; 4];
    var idx: i64 = 0;
    var val: i64 = 0;
    for ch in address {
        if ch == '.' {
            if idx < 3 {
                octets[idx] = val as u8;
                idx = idx + 1;
                val = 0;
            }
        } else if ch >= '0' && ch <= '9' {
            val = val * 10 + (ch - '0');
        }
    }
    octets[idx] = val as u8;
    for i in 4 {
        buf[4 + i] = octets[i];
    }
}

fn quic_runtime_start(path: const u8[:], prepared: PreparedSite&,
    use_reuseport: bool = false, conn_quota: i64 = 0) -> QuicRuntime {
        if !prepared.quic_enabled {
            return QuicRuntime {
            };
        }
        var addr_buf: u8[20] = [0; 20];
        fill_configured_v4(addr_buf, prepared.has_address, prepared.address, prepared.port as u16);
        let udp_fd = if use_reuseport {
            silly_quic::udp_open_reuseport(addr_buf)
        } else {
            silly_quic::udp_open(addr_buf)
        };
        if udp_fd < 0 {
            write_stderr(str(path, ": quic: udp_open failed on port ", prepared.port, " (error ", udp_fd, ")\n"));
            return QuicRuntime {
            };
        }
        let quota = if conn_quota > 0 {
            conn_quota
        } else {
            prepared.max_connections
        };
        let provider = silly_quic_provider::provider_create(
            prepared.tls_chain_path, prepared.tls_key_path, quota);
        if !silly_quic_provider::provider_is_valid(provider) {
            let _ = silly_quic::udp_close(udp_fd);
            write_stderr(str(path, ": quic: TLS/QUIC provider initialization failed\n"));
            return QuicRuntime {
            };
        }
        let bound_port = silly_quic::udp_port(udp_fd);
        return QuicRuntime {
            active: true,
            udp_fd: udp_fd,
            provider: provider,
            port: bound_port
        };
    }

fn quic_runtime_check(path: const u8[:], prepared: PreparedSite&) -> bool {
    if !prepared.quic_enabled {
        return true;
    }
    var rt = quic_runtime_start(path, prepared);
    if !rt.active {
        return false;
    }
    quic_runtime_stop(rt);
    return true;
}

fn quic_runtime_stop(rt: QuicRuntime&) {
    if rt.udp_fd >= 0 {
        let _ = silly_quic::udp_close(rt.udp_fd);
        rt.udp_fd = -1;
    }
    if silly_quic_provider::provider_is_valid(rt.provider) {
        rt.provider = silly_quic_provider::provider_destroy(rt.provider);
    }
    rt.active = false;
}

fn quic_runtime_flush_conn(udp_fd: i64, provider: silly_quic_provider::QuicEngineVtable,
    conn_id: i64, peer: const u8[:], local: const u8[:], out_pkt: u8[:]) {
        var written = silly_quic_provider::provider_write_pkt(provider, conn_id, out_pkt);
        while written > 0 {
            let _ = silly_quic::udp_send(udp_fd, out_pkt[..written], peer, local);
            written = silly_quic_provider::provider_write_pkt(provider, conn_id, out_pkt);
        }
    }

struct QuicLoopConfig {
    udp_fd: i64,
    provider_handle: i64,
    stop_fd: i64,
    policy: http3::Http3HandshakePolicy,
    idle_timeout_ms: i64,
    max_conns: i64,
    flow: http3::H3FlowLimits = http3::H3FlowLimits {
    },
    conn_quota: i64 = 0,
    graceful_shutdown_timeout_ms: i64 = 0,
    worker_idx: i64 = 0,
    qpack_encoder_table_capacity: i64 = 0,
    qpack_decoder_table_capacity: i64 = 0,
    qpack_blocked_streams: i64 = 0,
    docroot_fd: i64 = -1,
    docroot_path: u8[..256] = [],
}

fn quic_dispatch_polled_event(
    target: H3DispatchTarget,
    conn_table: H3ConnTable&,
    ev: i64,
    ev_meta: i64[:],
    ev_data: u8[:],
    now_ms: i64,
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
    qenc: http3_qpack::QpackEncoder&,
    qenc_t: http3_qpack::QpackDynamicTable&,
    sched_rt: H3SchedRuntime&,
    sched: http3::H3PriorityScheduler&,
    docroot_fd: i64,
    docroot_path: const u8[:],
) {
    let conn_id = ev_meta[0];
    if ev == silly_quic::QUIC_EV_CONN_CLOSE {
        let idx = h3_conn_table_find(conn_table, conn_id);
        if idx >= 0 {
            h3_conn_table_close(conn_table, idx);
        }
        return;
    }
    let ev_len = ev_meta[2];
    h3_dispatch_stream_event(conn_table, conn_id, target, H3StreamEvent {
        ev_type: ev,
        stream_id: ev_meta[1],
        data: ev_data[..ev_len],
        now_ms: now_ms,
    }, qdec, qdec_t, qenc, qenc_t, sched_rt, sched, docroot_fd, docroot_path);
}

/// Advance two-phase graceful drain; returns true when all connections are closed.
fn quic_drain_step(conn_table: H3ConnTable&, sched: http3::H3PriorityScheduler&, target: H3DispatchTarget,
    now_ms: i64, drain_deadline_ms: i64, has_timeout: bool) -> bool {
        let expired = has_timeout && now_ms >= drain_deadline_ms;
        for i in conn_table.slots.len {
            if conn_table.slots[i].active {
                let idle = conn_table.slots[i].conn.active == 0
                    && conn_table.slots[i].running_requests == 0
                    && conn_table.slots[i].streaming_requests == 0
                    && sched.active_count == 0;
                if idle || expired {
                    h3_close_with_err(conn_table, i, target, http3_wire::H3_NO_ERROR);
                }
            }
        }
        return (conn_table.active_count == 0 && sched.active_count == 0) || expired;
    }

/// Wait on stop_fd (until draining) and udp_fd using poll with clamped timeout.
fn quic_poll_wait(stop_fd: i64, udp_fd: i64, draining: bool,
    drain_deadline_ms: i64, has_timeout: bool, has_pending_sched: bool) {
        var timeout_ms: i64 = if has_pending_sched { 0 } else { 50 };
        if draining && has_timeout {
            let rem = drain_deadline_ms - silly_transport::monotonic_ms().count;
            timeout_ms = if rem < 0 {
                0
            } else {
                min(timeout_ms, rem)
            };
        }
        timeout_ms = max(0, min(timeout_ms, 50));
        if draining {
            var ev: i32[1] = [0];
            let _ = silly_transport::poll([udp_fd as i32], [silly_transport::READ], ev, timeout_ms as i32);
        } else {
            var ev: i32[2] = [0; 2];
            let _ = silly_transport::poll([stop_fd as i32, udp_fd as i32],
                [silly_transport::READ, silly_transport::READ], ev, timeout_ms as i32);
        }
    }

struct QuicRecvState {
    provider: silly_quic_provider::QuicEngineVtable,
    h3_cfg: http3::Http3ListenerConfig,
    quota: i64,
    draining: bool,
    last_conn_id: i64,
}

/// Receive UDP packets, accept new Initials if not draining, and dispatch QUIC events.
fn quic_recv_and_dispatch(
    cfg: QuicLoopConfig,
    ring: http3::Http3RetryKeyRing&,
    conn_table: H3ConnTable&,
    state: QuicRecvState&,
    peer: u8[:],
    local: u8[:],
    qdec: http3_qpack::QpackDecoder&,
    qdec_t: http3_qpack::QpackDynamicTable&,
    qenc: http3_qpack::QpackEncoder&,
    qenc_t: http3_qpack::QpackDynamicTable&,
    qdec1: http3_qpack::QpackDecoder&,
    qdec_t1: http3_qpack::QpackDynamicTable&,
    qenc1: http3_qpack::QpackEncoder&,
    qenc_t1: http3_qpack::QpackDynamicTable&,
    qdec2: http3_qpack::QpackDecoder&,
    qdec_t2: http3_qpack::QpackDynamicTable&,
    qenc2: http3_qpack::QpackEncoder&,
    qenc_t2: http3_qpack::QpackDynamicTable&,
    qdec3: http3_qpack::QpackDecoder&,
    qdec_t3: http3_qpack::QpackDynamicTable&,
    qenc3: http3_qpack::QpackEncoder&,
    qenc_t3: http3_qpack::QpackDynamicTable&,
    sched_rt: H3SchedRuntime&,
    sched: http3::H3PriorityScheduler&,
) {
    var pkt: u8[2048] = [0; 2048];
    var out_pkt: u8[2048] = [0; 2048];
    var ev_data: u8[4096] = [0; 4096];
    var ev_meta: i64[8] = [0; 8];
    let target = H3DispatchTarget {
        provider: state.provider,
        udp_fd: cfg.udp_fd,
        peer: peer,
        local: local,
        out_pkt: out_pkt,
    };
    let init_budget = QuicInitialBudget {
        idle_timeout_ms: cfg.idle_timeout_ms,
        max_conns: state.quota,
        draining: state.draining,
    };
    var n = silly_quic::udp_recv(cfg.udp_fd, pkt, peer, local);
    while n > 0 {
        var cid = silly_quic_provider::provider_recv_existing(
            state.provider, pkt[..n], peer, local);
        if cid == silly_quic::QUIC_RECV_NEW_INITIAL {
            cid = quic_handle_new_initial(target, cfg.policy, ring, pkt[..n], init_budget);
        }
        if cid > 0 {
            state.last_conn_id = cid;
            h3_flush_conn_pkts(target, cid);
        }
        var ev = silly_quic_provider::provider_poll_event(state.provider, ev_data, ev_meta);
        while ev > 0 {
            state.last_conn_id = ev_meta[0];
            if ev == silly_quic::QUIC_EV_CONN_OPEN {
                let io = H3IoTarget {
                    provider: state.provider,
                    udp_fd: cfg.udp_fd,
                    conn_id: state.last_conn_id,
                };
                let opened = h3_conn_table_open(
                    conn_table, io, state.h3_cfg, silly_transport::monotonic_ms().count, out_pkt);
                if opened >= 0 {
                    let bcap = min(state.h3_cfg.qpack_blocked_streams, state.h3_cfg.max_streams);
                    let s = opened % 4;
                    if s == 0 {
                        http3_qpack::qpack_table_init(qdec_t, state.h3_cfg.qpack_decoder_table_capacity);
                        http3_qpack::qpack_decoder_init(qdec, bcap);
                        http3_qpack::qpack_encoder_init(
                            qenc, qenc_t, state.h3_cfg.qpack_encoder_table_capacity);
                    } else if s == 1 {
                        http3_qpack::qpack_table_init(qdec_t1, state.h3_cfg.qpack_decoder_table_capacity);
                        http3_qpack::qpack_decoder_init(qdec1, bcap);
                        http3_qpack::qpack_encoder_init(
                            qenc1, qenc_t1, state.h3_cfg.qpack_encoder_table_capacity);
                    } else if s == 2 {
                        http3_qpack::qpack_table_init(qdec_t2, state.h3_cfg.qpack_decoder_table_capacity);
                        http3_qpack::qpack_decoder_init(qdec2, bcap);
                        http3_qpack::qpack_encoder_init(
                            qenc2, qenc_t2, state.h3_cfg.qpack_encoder_table_capacity);
                    } else {
                        http3_qpack::qpack_table_init(qdec_t3, state.h3_cfg.qpack_decoder_table_capacity);
                        http3_qpack::qpack_decoder_init(qdec3, bcap);
                        http3_qpack::qpack_encoder_init(
                            qenc3, qenc_t3, state.h3_cfg.qpack_encoder_table_capacity);
                    }
                }
            } else {
                let sidx = h3_conn_table_find(conn_table, ev_meta[0]);
                let s = if sidx >= 0 { sidx % 4 } else { 0 };
                let now_ms = silly_transport::monotonic_ms().count;
                if s == 0 {
                    quic_dispatch_polled_event(
                        target, conn_table, ev, ev_meta, ev_data, now_ms, qdec, qdec_t, qenc, qenc_t,
                        sched_rt, sched, cfg.docroot_fd, cfg.docroot_path);
                } else if s == 1 {
                    quic_dispatch_polled_event(
                        target, conn_table, ev, ev_meta, ev_data, now_ms, qdec1, qdec_t1, qenc1, qenc_t1,
                        sched_rt, sched, cfg.docroot_fd, cfg.docroot_path);
                } else if s == 2 {
                    quic_dispatch_polled_event(
                        target, conn_table, ev, ev_meta, ev_data, now_ms, qdec2, qdec_t2, qenc2, qenc_t2,
                        sched_rt, sched, cfg.docroot_fd, cfg.docroot_path);
                } else {
                    quic_dispatch_polled_event(
                        target, conn_table, ev, ev_meta, ev_data, now_ms, qdec3, qdec_t3, qenc3, qenc_t3,
                        sched_rt, sched, cfg.docroot_fd, cfg.docroot_path);
                }
            }
            ev = silly_quic_provider::provider_poll_event(state.provider, ev_data, ev_meta);
        }
        if state.last_conn_id > 0 {
            h3_flush_conn_pkts(target, state.last_conn_id);
        }
        n = silly_quic::udp_recv(cfg.udp_fd, pkt, peer, local);
    }
}

thread_fn quic_runtime_loop(cfg: QuicLoopConfig) {
    let provider = silly_quic_provider::QuicEngineVtable {
        handle: cfg.provider_handle
    };
    let quota = if cfg.conn_quota > 0 {
        cfg.conn_quota
    } else {
        cfg.max_conns
    };
    let _ = silly_quic_provider::provider_set_transport_params(
        provider, min(cfg.flow.max_streams_bidi, http3::H3_MAX_STREAMS),
        cfg.flow.input_window_size, cfg.flow.conn_window_size, cfg.idle_timeout_ms);
    var ring = quic_init_retry_ring(cfg.policy, silly_transport::monotonic_ms().count);
    var stop_byte: u8[1] = [0];
    var out_pkt: u8[2048] = [0; 2048];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var last_conn_id: i64 = 0;
    var conn_table = H3ConnTable {
    };
    var sched_rt = H3SchedRuntime {
    };
    var sched = http3::H3PriorityScheduler {
    };
    var qdec = http3_qpack::QpackDecoder {
    };
    var qdec_t = http3_qpack::QpackDynamicTable {
    };
    var qenc = http3_qpack::QpackEncoder {
    };
    var qenc_t = http3_qpack::QpackDynamicTable {};
    var qdec1 = http3_qpack::QpackDecoder {};
    var qdec_t1 = http3_qpack::QpackDynamicTable {};
    var qenc1 = http3_qpack::QpackEncoder {};
    var qenc_t1 = http3_qpack::QpackDynamicTable {};
    var qdec2 = http3_qpack::QpackDecoder {};
    var qdec_t2 = http3_qpack::QpackDynamicTable {};
    var qenc2 = http3_qpack::QpackEncoder {};
    var qenc_t2 = http3_qpack::QpackDynamicTable {};
    var qdec3 = http3_qpack::QpackDecoder {};
    var qdec_t3 = http3_qpack::QpackDynamicTable {};
    var qenc3 = http3_qpack::QpackEncoder {};
    var qenc_t3 = http3_qpack::QpackDynamicTable {};
    h3_conn_table_init(conn_table, quota);
    var h3_cfg = http3::default_http3_listener_config();
    h3_cfg.max_streams = cfg.flow.max_streams_bidi;
    h3_cfg.input_window_size = cfg.flow.input_window_size;
    h3_cfg.max_concurrent_streaming_requests = cfg.flow.max_concurrent_streaming_requests;
    h3_cfg.idle_timeout_ms = cfg.idle_timeout_ms;
    h3_cfg.graceful_shutdown_timeout_ms = cfg.graceful_shutdown_timeout_ms;
    h3_cfg.qpack_encoder_table_capacity = cfg.qpack_encoder_table_capacity;
    h3_cfg.qpack_decoder_table_capacity = cfg.qpack_decoder_table_capacity;
    h3_cfg.qpack_blocked_streams = cfg.qpack_blocked_streams;
    var draining = false;
    var drain_deadline_ms: i64 = 0;
    let has_drain_timeout = cfg.graceful_shutdown_timeout_ms > 0;
    while true {
        let target = H3DispatchTarget {
            provider: provider,
            udp_fd: cfg.udp_fd,
            peer: peer,
            local: local,
            out_pkt: out_pkt,
        };
        if !draining {
            let stop_read = silly_transport::read(silly_transport::Descriptor {
                fd: cfg.stop_fd as i32
            }, stop_byte);
            if stop_read.status != silly_transport::IoStatus.WouldBlock {
                draining = true;
                let now_ms = silly_transport::monotonic_ms().count;
                if has_drain_timeout {
                    drain_deadline_ms = now_ms + cfg.graceful_shutdown_timeout_ms;
                }
                for i in conn_table.slots.len {
                    if conn_table.slots[i].active {
                        h3_dispatch_goaway(conn_table.slots[i], target, now_ms, cfg.graceful_shutdown_timeout_ms);
                    }
                }
            }
        }
        var recv_state = QuicRecvState {
            provider: provider,
            h3_cfg: h3_cfg,
            quota: quota,
            draining: draining,
            last_conn_id: last_conn_id,
        };
        quic_recv_and_dispatch(
            cfg, ring, conn_table, recv_state, peer, local,
            qdec, qdec_t, qenc, qenc_t,
            qdec1, qdec_t1, qenc1, qenc_t1,
            qdec2, qdec_t2, qenc2, qenc_t2,
            qdec3, qdec_t3, qenc3, qenc_t3, sched_rt, sched);
        last_conn_id = recv_state.last_conn_id;
        let _ = silly_quic_provider::provider_handle_expiry(provider);
        var has_pending_sched = false;
        for i in conn_table.slots.len {
            if conn_table.slots[i].active {
                if h3_sched_pump_conn(sched_rt, sched, conn_table, i, target) {
                    has_pending_sched = true;
                }
            }
        }
        if conn_table.active_count > 0 && last_conn_id > 0 {
            h3_flush_conn_pkts(target, last_conn_id);
        }
        if draining && quic_drain_step(conn_table, sched, target,
            silly_transport::monotonic_ms().count, drain_deadline_ms, has_drain_timeout) {
                break;
            }
        quic_poll_wait(cfg.stop_fd, cfg.udp_fd, draining, drain_deadline_ms, has_drain_timeout,
            has_pending_sched);
    }
    quic_zero_retry_ring(ring);
}
