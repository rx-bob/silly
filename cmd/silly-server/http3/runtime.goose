namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import os;
import std;

import http3.conns;
import http3.dispatch;
import http3.handshake;
import http3.migration_runtime;
import http3.resumption_runtime;
import http3.sched_runtime;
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
    ticket_enabled: bool = false,
    allow_early_data: bool = false,
    max_tickets: i64 = 2,
    ticket_lifetime_s: i64 = 3600,
    ticket_seed: H3SharedTicketSeed = H3SharedTicketSeed {
    },
    store_file: bool = false,
    ticket_path: u8[..256] = [],
    service_uid: i64 = 0,
    active_migration: bool = true,
    key_update_packets: i64 = 0,
    access_log_registry: i64 = 0,
    access_sink_ids: i64[256] = [0; 256],
    access_plan: i64 = 0,
    status_enabled: bool = false,
    status_epoch: i64 = 0,
    duration_stats: bool = false,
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
        var timeout_ms: i64 = if has_pending_sched {
            0
        } else {
            50
        };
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

thread_fn quic_runtime_loop(cfg: QuicLoopConfig) {
    let provider = silly_quic_provider::QuicEngineVtable {
        handle: cfg.provider_handle
    };
    var quota = cfg.max_conns;
    if cfg.conn_quota > 0 {
        quota = cfg.conn_quota;
    }
    let _ = silly_quic_provider::provider_set_transport_params(
        provider, min(cfg.flow.max_streams_bidi, http3::H3_MAX_STREAMS),
        cfg.flow.input_window_size, cfg.flow.conn_window_size, cfg.idle_timeout_ms);
    var res_state = h3_resumption_setup(provider, http3::Http3ResumptionPolicy {
        enabled: cfg.ticket_enabled,
        allow_early_data: cfg.allow_early_data,
        max_tickets: cfg.max_tickets,
        ticket_lifetime_s: cfg.ticket_lifetime_s,
    }, cfg.ticket_seed.keys, cfg.ticket_seed.count, cfg.ticket_seed.scope_digest,
        silly_transport::monotonic_ms().count);
    res_state.store_file = cfg.store_file;
    res_state.service_uid = cfg.service_uid;
    for ti in min(cfg.ticket_path.len, 256) {
        res_state.ticket_path.push(cfg.ticket_path[ti]);
    }
    var ring = quic_init_retry_ring(cfg.policy, silly_transport::monotonic_ms().count);
    var stop_byte: u8[1] = [0];
    var out_pkt: u8[2048] = [0; 2048];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var last_conn_id: i64 = 0;
    var conn_table = H3ConnTable {
    };
    var sched = http3::H3PriorityScheduler {
    };
    var qdec0 = http3_qpack::QpackDecoder {
    };
    var qdec_t0 = http3_qpack::QpackDynamicTable {
    };
    var qenc0 = http3_qpack::QpackEncoder {
    };
    var qenc_t0 = http3_qpack::QpackDynamicTable {
    };
    var qdec1 = http3_qpack::QpackDecoder {
    };
    var qdec_t1 = http3_qpack::QpackDynamicTable {
    };
    var qenc1 = http3_qpack::QpackEncoder {
    };
    var qenc_t1 = http3_qpack::QpackDynamicTable {
    };
    var qdec2 = http3_qpack::QpackDecoder {
    };
    var qdec_t2 = http3_qpack::QpackDynamicTable {
    };
    var qenc2 = http3_qpack::QpackEncoder {
    };
    var qenc_t2 = http3_qpack::QpackDynamicTable {
    };
    var qdec3 = http3_qpack::QpackDecoder {
    };
    var qdec_t3 = http3_qpack::QpackDynamicTable {
    };
    var qenc3 = http3_qpack::QpackEncoder {
    };
    var qenc_t3 = http3_qpack::QpackDynamicTable {
    };
    h3_conn_table_init(conn_table, quota);
    h3_access_init(conn_table.access, cfg.access_log_registry, cfg.access_sink_ids,
        cfg.access_plan, cfg.provider_handle);
    conn_table.resumption_policy = res_state.policy;
    conn_table.key_update_policy = http3::Http3KeyUpdatePolicy {
        packet_threshold: cfg.key_update_packets,
    };
    var mig_flag: i64 = 0;
    if cfg.active_migration {
        mig_flag = 1;
    }
    let _ = silly_quic_provider::provider_set_migration_policy(provider, mig_flag, 8);
    for di in cfg.docroot_path.len {
        conn_table.docroot_path.push(cfg.docroot_path[di]);
    }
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
    var h3_status_seq: i64 = 0;
    var h3_status_last_ms: i64 = -1;
    while true {
        if cfg.status_enabled {
            let status_now = silly::status_clock();
            if h3_status_last_ms < 0 || status_now - h3_status_last_ms >= silly::STATUS_PERIOD_MS {
                h3_status_seq += 1;
                h3_status_last_ms = status_now;
                var frame = silly::H3StatusFrame {
                    epoch: cfg.status_epoch,
                    worker_idx: cfg.worker_idx,
                    sequence: h3_status_seq,
                    sampled_ms: status_now,
                    ..
                };
                for ci in conn_table.slots.len {
                    if conn_table.slots[ci].active {
                        frame.connections += 1;
                        frame.established += 1;
                        frame.open_streams += conn_table.slots[ci].open_bidi_count;
                        frame.running_streams += conn_table.slots[ci].running_requests;
                        frame.streaming_streams += conn_table.slots[ci].streaming_requests;
                        if draining {
                            frame.draining += 1;
                        }
                    }
                }
                silly::h3_status_publish(frame);
            }
        }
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
        var ev_data: u8[4096] = [0; 4096];
        var ev_meta: i64[8] = [0; 8];
        while quic_recv_one_pkt(cfg, ring, recv_state, target, peer, local) {
            var ev = silly_quic_provider::provider_poll_event(provider, ev_data, ev_meta);
            while ev > 0 {
                recv_state.last_conn_id = ev_meta[0];
                if ev == silly_quic::QUIC_EV_EARLY_CONN_OPEN || ev == silly_quic::QUIC_EV_CONN_OPEN {
                    let is_early = ev == silly_quic::QUIC_EV_EARLY_CONN_OPEN;
                    let existing = h3_conn_table_find(conn_table, ev_meta[0]);
                    var opened: i64 = -1;
                    if existing >= 0 {
                        if !is_early {
                            h3_conn_open_mark_established(conn_table.slots[existing], false, ev_meta[3]);
                        }
                    } else {
                        opened = quic_open_conn_slot(conn_table, recv_state, target);
                        if opened >= 0 {
                            h3_conn_open_mark_established(conn_table.slots[opened], is_early, ev_meta[3]);
                        }
                    }
                    if opened >= 0 {
                        let bcap = min(h3_cfg.qpack_blocked_streams, h3_cfg.max_streams);
                        let dc = h3_cfg.qpack_decoder_table_capacity;
                        let ec = h3_cfg.qpack_encoder_table_capacity;
                        let s = opened % 4;
                        if s == 0 {
                            http3_qpack::qpack_table_init(qdec_t0, dc);
                            http3_qpack::qpack_decoder_init(qdec0, bcap);
                            http3_qpack::qpack_encoder_init(qenc0, qenc_t0, ec);
                        } else if s == 1 {
                            http3_qpack::qpack_table_init(qdec_t1, dc);
                            http3_qpack::qpack_decoder_init(qdec1, bcap);
                            http3_qpack::qpack_encoder_init(qenc1, qenc_t1, ec);
                        } else if s == 2 {
                            http3_qpack::qpack_table_init(qdec_t2, dc);
                            http3_qpack::qpack_decoder_init(qdec2, bcap);
                            http3_qpack::qpack_encoder_init(qenc2, qenc_t2, ec);
                        } else {
                            http3_qpack::qpack_table_init(qdec_t3, dc);
                            http3_qpack::qpack_decoder_init(qdec3, bcap);
                            http3_qpack::qpack_encoder_init(qenc3, qenc_t3, ec);
                        }
                    }
                } else {
                    let now_ms = silly_transport::monotonic_ms().count;
                    let slot_idx = quic_handle_ev_close_or_slot(conn_table, ev, ev_meta[0], now_ms);
                    if slot_idx >= 0 {
                        let s = slot_idx % 4;
                        let stream_ev = H3StreamEvent {
                            ev_type: ev,
                            stream_id: ev_meta[1],
                            data: ev_data[..ev_meta[2]],
                            now_ms: now_ms,
                            is_0rtt: ev_meta[3] != 0,
                        };
                        if http3::h3_is_client_unidi_stream(stream_ev.stream_id) {
                            var res = H3UniTypeResult {
                                ..
                            };
                            if h3_prepare_unidi_event(conn_table, slot_idx, target, stream_ev, res) {
                                let chunk = stream_ev.data[res.off..];
                                let sub_ev = H3StreamEvent {
                                    ev_type: ev,
                                    stream_id: stream_ev.stream_id,
                                    data: chunk,
                                    now_ms: now_ms,
                                };
                                if res.stype == 0x00 {
                                    if h3_process_control_chunk(conn_table, slot_idx, target, chunk, sched) {
                                        if s == 0 {
                                            h3_apply_peer_qpack_settings(conn_table, slot_idx, target, qenc0, qenc_t0);
                                        } else if s == 1 {
                                            h3_apply_peer_qpack_settings(conn_table, slot_idx, target, qenc1, qenc_t1);
                                        } else if s == 2 {
                                            h3_apply_peer_qpack_settings(conn_table, slot_idx, target, qenc2, qenc_t2);
                                        } else {
                                            h3_apply_peer_qpack_settings(conn_table, slot_idx, target, qenc3, qenc_t3);
                                        }
                                    }
                                } else if res.stype == 0x02 {
                                    if s == 0 {
                                        h3_feed_qpack_enc_stream(conn_table, slot_idx, target, sub_ev, qdec0, qdec_t0);
                                        h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc0, qenc_t0);
                                    } else if s == 1 {
                                        h3_feed_qpack_enc_stream(conn_table, slot_idx, target, sub_ev, qdec1, qdec_t1);
                                        h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc1, qenc_t1);
                                    } else if s == 2 {
                                        h3_feed_qpack_enc_stream(conn_table, slot_idx, target, sub_ev, qdec2, qdec_t2);
                                        h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc2, qenc_t2);
                                    } else {
                                        h3_feed_qpack_enc_stream(conn_table, slot_idx, target, sub_ev, qdec3, qdec_t3);
                                        h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc3, qenc_t3);
                                    }
                                } else if res.stype == 0x03 {
                                    if s == 0 {
                                        h3_feed_qpack_dec_stream(conn_table, slot_idx, target, sub_ev, qenc0, qenc_t0);
                                    } else if s == 1 {
                                        h3_feed_qpack_dec_stream(conn_table, slot_idx, target, sub_ev, qenc1, qenc_t1);
                                    } else if s == 2 {
                                        h3_feed_qpack_dec_stream(conn_table, slot_idx, target, sub_ev, qenc2, qenc_t2);
                                    } else {
                                        h3_feed_qpack_dec_stream(conn_table, slot_idx, target, sub_ev, qenc3, qenc_t3);
                                    }
                                }
                            }
                        } else if ev == silly_quic::QUIC_EV_STREAM_RESET || ev == silly_quic::QUIC_EV_STOP_SENDING {
                            if s == 0 {
                                h3_handle_stream_reset(conn_table, slot_idx, target, stream_ev.stream_id, qdec0, sched);
                            } else if s == 1 {
                                h3_handle_stream_reset(conn_table, slot_idx, target, stream_ev.stream_id, qdec1, sched);
                            } else if s == 2 {
                                h3_handle_stream_reset(conn_table, slot_idx, target, stream_ev.stream_id, qdec2, sched);
                            } else {
                                h3_handle_stream_reset(conn_table, slot_idx, target, stream_ev.stream_id, qdec3, sched);
                            }
                        } else if http3::h3_is_client_bidi_stream(stream_ev.stream_id) {
                            if s == 0 {
                                h3_dispatch_bidi_stream(conn_table, slot_idx, target, stream_ev, qdec0, qdec_t0);
                                h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc0, qenc_t0);
                            } else if s == 1 {
                                h3_dispatch_bidi_stream(conn_table, slot_idx, target, stream_ev, qdec1, qdec_t1);
                                h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc1, qenc_t1);
                            } else if s == 2 {
                                h3_dispatch_bidi_stream(conn_table, slot_idx, target, stream_ev, qdec2, qdec_t2);
                                h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc2, qenc_t2);
                            } else {
                                h3_dispatch_bidi_stream(conn_table, slot_idx, target, stream_ev, qdec3, qdec_t3);
                                h3_stage_ready_streams(conn_table, slot_idx, target, sched, qenc3, qenc_t3);
                            }
                        }
                    }
                }
                if ev == silly_quic::QUIC_EV_PATH_VALIDATED || ev == silly_quic::QUIC_EV_PATH_FAILED
                    || ev == silly_quic::QUIC_EV_KEY_UPDATED {
                        h3_handle_migration_event(conn_table, ev, ev_meta, ev_data);
                }
                ev = silly_quic_provider::provider_poll_event(provider, ev_data, ev_meta);
            }
            if recv_state.last_conn_id > 0 {
                h3_flush_conn_pkts_path(target, conn_table, recv_state.last_conn_id);
            }
        }
        last_conn_id = recv_state.last_conn_id;
        let _ = silly_quic_provider::provider_handle_expiry(provider);
        let now_ms = silly_transport::monotonic_ms().count;
        h3_resumption_tick(res_state, provider, now_ms);
        let has_pending_sched = h3_sched_pump(sched, conn_table, target);
        h3_flush_all_active_conns(target, conn_table);
        if draining && quic_drain_step(conn_table, sched, target, now_ms, drain_deadline_ms, has_drain_timeout) {
            break;
        }
        quic_poll_wait(cfg.stop_fd, cfg.udp_fd, draining, drain_deadline_ms, has_drain_timeout, has_pending_sched);
    }
    quic_zero_retry_ring(ring);
    http3::h3_ticket_ring_zero(res_state.ring);
}
