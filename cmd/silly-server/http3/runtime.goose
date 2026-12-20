namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import os;
import std;

import http3.conns;
import http3.dispatch;
import prepare;
import quic.provider;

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
        return QuicRuntime {};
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
        return QuicRuntime {};
    }
    let quota = if conn_quota > 0 { conn_quota } else { prepared.max_connections };
    let provider = silly_quic_provider::provider_create(
        prepared.tls_chain_path, prepared.tls_key_path, quota);
    if !silly_quic_provider::provider_is_valid(provider) {
        let _ = silly_quic::udp_close(udp_fd);
        write_stderr(str(path, ": quic: TLS/QUIC provider initialization failed\n"));
        return QuicRuntime {};
    }
    let bound_port = silly_quic::udp_port(udp_fd);
    return QuicRuntime { active: true, udp_fd: udp_fd, provider: provider, port: bound_port };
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

fn quic_build_handshake_policy(retry_flag: i64, amp_limit: i64, rtt_mult: i64,
    max_init_pkts: i64, max_handshakes: i64, retry_lifetime_ms: i64) -> http3::Http3HandshakePolicy {
        return http3::Http3HandshakePolicy {
            retry_enabled: retry_flag != 0,
            amp_limit: amp_limit,
            handshake_timeout_rtt_multiplier: rtt_mult,
            max_initial_handshake_packets: max_init_pkts,
            max_concurrent_handshakes: max_handshakes,
            retry_token_lifetime_ms: retry_lifetime_ms,
        };
    }

fn quic_init_retry_ring(policy: http3::Http3HandshakePolicy, now_ms: i64) -> http3::Http3RetryKeyRing {
    var ring = http3::Http3RetryKeyRing {
        rotation_period_ms: http3::H3_RETRY_KEY_ROTATION_PERIOD_MS,
        token_lifetime_ms: policy.retry_token_lifetime_ms,
    };
    if policy.retry_enabled {
        var secret: u8[32] = [0; 32];
        let _ = silly_quic::rand_bytes(secret);
        ring.active_secret = secret;
        ring.rotation_start_ms = now_ms;
    }
    return ring;
}

fn quic_zero_retry_ring(ring: http3::Http3RetryKeyRing&) {
    http3::h3_retry_key_zero(ring);
    var i: i64 = 0;
    while i < 32 {
        ring.active_secret[i] = 0;
        i += 1;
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
}

struct QuicInitialHeader {
    version: i64,
    dcid: const u8[:],
    scid: const u8[:],
    token: const u8[:],
    pkt_len: i64,
    now_ms: i64,
}

fn quic_send_stateless_retry(
    target: H3DispatchTarget,
    policy: http3::Http3HandshakePolicy,
    ring: http3::Http3RetryKeyRing&,
    hdr: QuicInitialHeader,
) -> i64 {
    if http3::h3_retry_key_rotation_due(ring, hdr.now_ms) {
        var new_secret: u8[32] = [0; 32];
        let _ = silly_quic::rand_bytes(new_secret);
        http3::h3_retry_key_rotate(ring, new_secret, hdr.now_ms);
    }
    var retry_scid: u8[16] = [0; 16];
    let _ = silly_quic::rand_bytes(retry_scid);
    var token_buf: u8[256] = [0; 256];
    let gen_args = silly_quic::QuicRetryGenArgs {
        secret: ring.active_secret,
        version: hdr.version,
        peer: target.peer,
        retry_scid: retry_scid,
        odcid: hdr.dcid,
        now_ns: hdr.now_ms * 1000000,
    };
    let tok_len = silly_quic::generate_retry_token(gen_args, token_buf);
    if tok_len <= 0 {
        return 0;
    }
    let written = silly_quic::write_retry(hdr.version, hdr.scid, retry_scid, hdr.dcid,
        token_buf[..tok_len], target.out_pkt);
    if written > 0 && written <= policy.amp_limit * hdr.pkt_len {
        let _ = silly_quic::udp_send(target.udp_fd, target.out_pkt[..written],
            target.peer, target.local);
    }
    return 0;
}

fn quic_verify_and_accept(
    target: H3DispatchTarget,
    policy: http3::Http3HandshakePolicy,
    ring: http3::Http3RetryKeyRing,
    pkt: const u8[:],
    hdr: QuicInitialHeader,
    idle_timeout_ms: i64,
) -> i64 {
    var odcid: u8[20] = [0; 20];
    let timeout_ns = policy.retry_token_lifetime_ms * 1000000;
    let now_ns = hdr.now_ms * 1000000;
    let active_args = silly_quic::QuicRetryVerifyArgs {
        secret: ring.active_secret,
        version: hdr.version,
        peer: target.peer,
        dcid: hdr.dcid,
        token: hdr.token,
        timeout_ns: timeout_ns,
        now_ns: now_ns,
    };
    var odcid_len = silly_quic::verify_retry_token(active_args, odcid);
    if odcid_len < 0 && http3::h3_retry_key_prev_valid(ring, hdr.now_ms) {
        let prev_args = silly_quic::QuicRetryVerifyArgs {
            secret: ring.prev_secret,
            version: hdr.version,
            peer: target.peer,
            dcid: hdr.dcid,
            token: hdr.token,
            timeout_ns: timeout_ns,
            now_ns: now_ns,
        };
        odcid_len = silly_quic::verify_retry_token(prev_args, odcid);
    }
    if odcid_len < 0 {
        return 0;
    }
    var params_i64: i64[5] = [
        policy.amp_limit,
        policy.max_initial_handshake_packets,
        policy.handshake_timeout_rtt_multiplier,
        idle_timeout_ms,
        http3::h3_handshake_effective_timeout_ms(policy, idle_timeout_ms, 333),
    ];
    let accept_args = silly_quic::QuicAcceptArgs {
        pkt: pkt,
        peer: target.peer,
        local: target.local,
        odcid: odcid[..odcid_len],
        retry_scid: hdr.dcid,
        retry_verified: 1,
        params_i64: params_i64,
    };
    return silly_quic_provider::provider_accept_conn(target.provider, accept_args);
}

fn quic_handle_new_initial(
    target: H3DispatchTarget,
    policy: http3::Http3HandshakePolicy,
    ring: http3::Http3RetryKeyRing&,
    pkt: const u8[:],
    idle_timeout_ms: i64,
    max_conns: i64,
    draining: bool = false,
) -> i64 {
    if draining || silly_quic_provider::provider_conn_count(target.provider) >= max_conns {
        return 0;
    }
    var meta: i64[8] = [0; 8];
    var dcid: u8[20] = [0; 20];
    var scid: u8[20] = [0; 20];
    var token: u8[256] = [0; 256];
    if silly_quic::decode_initial_hd(pkt, meta, dcid, scid, token) != 0 {
        return 0;
    }
    let now_ms = silly_transport::monotonic_ms().count;
    let probe = http3::H3InitialProbe {
        active_handshakes: silly_quic_provider::provider_handshake_count(target.provider),
        active_conns: silly_quic_provider::provider_conn_count(target.provider),
        max_conns: max_conns,
        is_initial: true,
        pkt_len: meta[1],
        token_len: meta[4],
    };
    let action = http3::h3_handshake_classify_initial(policy, probe);
    if action == http3::H3InitialAction.DropInvalid || action == http3::H3InitialAction.DropBudget {
        return 0;
    }
    if action == http3::H3InitialAction.AcceptDirect {
        var params_i64: i64[5] = [
            policy.amp_limit,
            policy.max_initial_handshake_packets,
            policy.handshake_timeout_rtt_multiplier,
            idle_timeout_ms,
            http3::h3_handshake_effective_timeout_ms(policy, idle_timeout_ms, 333),
        ];
        let accept_args = silly_quic::QuicAcceptArgs {
            pkt: pkt,
            peer: target.peer,
            local: target.local,
            odcid: dcid[..0],
            retry_scid: dcid[..0],
            retry_verified: 0,
            params_i64: params_i64,
        };
        return silly_quic_provider::provider_accept_conn(target.provider, accept_args);
    }
    let hdr = QuicInitialHeader {
        version: meta[0],
        dcid: dcid[..meta[2]],
        scid: scid[..meta[3]],
        token: token[..meta[4]],
        pkt_len: meta[1],
        now_ms: now_ms,
    };
    if action == http3::H3InitialAction.SendRetry {
        return quic_send_stateless_retry(target, policy, ring, hdr);
    }
    return quic_verify_and_accept(target, policy, ring, pkt, hdr, idle_timeout_ms);
}

fn quic_dispatch_polled_event(
    target: H3DispatchTarget,
    conn_table: H3ConnTable&,
    ev: i64,
    ev_meta: i64[:],
    ev_data: u8[:],
    now_ms: i64,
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
    h3_dispatch_stream_event(
        conn_table,
        conn_id,
        target,
        ev,
        ev_meta[1],
        ev_data[..ev_len],
        now_ms,
    );
}

/// Advance two-phase graceful drain; returns true when all connections are closed.
fn quic_drain_step(conn_table: H3ConnTable&, target: H3DispatchTarget,
    now_ms: i64, drain_deadline_ms: i64, has_timeout: bool) -> bool {
    let expired = has_timeout && now_ms >= drain_deadline_ms;
    for i in conn_table.slots.len {
        if conn_table.slots[i].active {
            let idle = conn_table.slots[i].conn.active == 0 && conn_table.slots[i].running_requests == 0 && conn_table.slots[i].streaming_requests == 0;
            if idle || expired {
                h3_close_with_err(conn_table, i, target, http3_wire::H3_NO_ERROR);
            }
        }
    }
    return conn_table.active_count == 0 || expired;
}

/// Wait on stop_fd (until draining) and udp_fd using poll with clamped timeout.
fn quic_poll_wait(stop_fd: i64, udp_fd: i64, draining: bool,
    drain_deadline_ms: i64, has_timeout: bool) {
    var timeout_ms: i64 = 50;
    if draining && has_timeout {
        let rem = drain_deadline_ms - silly_transport::monotonic_ms().count;
        timeout_ms = if rem < 0 { 0 } else { min(timeout_ms, rem) };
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

/// Receive UDP packets, accept new Initials if not draining, and dispatch QUIC events.
fn quic_recv_and_dispatch(cfg: QuicLoopConfig, provider: silly_quic_provider::QuicEngineVtable,
    ring: http3::Http3RetryKeyRing&, conn_table: H3ConnTable&, h3_cfg: http3::Http3ListenerConfig,
    pkt: u8[:], out_pkt: u8[:], peer: u8[:], local: u8[:],
    ev_data: u8[:], ev_meta: i64[:], quota: i64, draining: bool,
    last_conn_id: i64&) {
    let target = H3DispatchTarget {
        provider: provider, udp_fd: cfg.udp_fd, peer: peer, local: local, out_pkt: out_pkt,
    };
    var n = silly_quic::udp_recv(cfg.udp_fd, pkt, peer, local);
    while n > 0 {
        var cid = silly_quic_provider::provider_recv_existing(provider, pkt[..n], peer, local);
        if cid == silly_quic::QUIC_RECV_NEW_INITIAL {
            cid = quic_handle_new_initial(target, cfg.policy, ring, pkt[..n],
                cfg.idle_timeout_ms, quota, draining);
        }
        if cid > 0 {
            last_conn_id = cid;
            h3_flush_conn_pkts(target, cid);
        }
        var ev = silly_quic_provider::provider_poll_event(provider, ev_data, ev_meta);
        while ev > 0 {
            last_conn_id = ev_meta[0];
            if ev == silly_quic::QUIC_EV_CONN_OPEN {
                let io = H3IoTarget {
                    provider: provider, udp_fd: cfg.udp_fd, conn_id: last_conn_id,
                };
                let _ = h3_conn_table_open(
                    conn_table, io, h3_cfg, silly_transport::monotonic_ms().count, out_pkt);
            } else {
                quic_dispatch_polled_event(
                    target, conn_table, ev, ev_meta, ev_data,
                    silly_transport::monotonic_ms().count);
            }
            ev = silly_quic_provider::provider_poll_event(provider, ev_data, ev_meta);
        }
        if last_conn_id > 0 {
            h3_flush_conn_pkts(target, last_conn_id);
        }
        n = silly_quic::udp_recv(cfg.udp_fd, pkt, peer, local);
    }
}

thread_fn quic_runtime_loop(cfg: QuicLoopConfig) {
    let provider = silly_quic_provider::QuicEngineVtable { handle: cfg.provider_handle };
    let quota = if cfg.conn_quota > 0 { cfg.conn_quota } else { cfg.max_conns };
    let _ = silly_quic_provider::provider_set_transport_params(
        provider, min(cfg.flow.max_streams_bidi, http3::H3_MAX_STREAMS),
        cfg.flow.input_window_size, cfg.flow.conn_window_size, cfg.idle_timeout_ms);
    var ring = quic_init_retry_ring(cfg.policy, silly_transport::monotonic_ms().count);
    var pkt: u8[2048] = [0; 2048];
    var out_pkt: u8[2048] = [0; 2048];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var ev_data: u8[4096] = [0; 4096];
    var ev_meta: i64[8] = [0; 8];
    var last_conn_id: i64 = 0;
    var conn_table = H3ConnTable {};
    h3_conn_table_init(conn_table, quota);
    var h3_cfg = http3::default_http3_listener_config();
    h3_cfg.max_streams = cfg.flow.max_streams_bidi;
    h3_cfg.input_window_size = cfg.flow.input_window_size;
    h3_cfg.max_concurrent_streaming_requests = cfg.flow.max_concurrent_streaming_requests;
    h3_cfg.idle_timeout_ms = cfg.idle_timeout_ms;
    h3_cfg.graceful_shutdown_timeout_ms = cfg.graceful_shutdown_timeout_ms;
    var draining = false;
    var drain_deadline_ms: i64 = 0;
    let has_drain_timeout = cfg.graceful_shutdown_timeout_ms > 0;
    while true {
        let target = H3DispatchTarget {
            provider: provider, udp_fd: cfg.udp_fd, peer: peer, local: local, out_pkt: out_pkt,
        };
        if !draining {
            let stop_read = silly_transport::read(silly_transport::Descriptor { fd: cfg.stop_fd as i32 }, pkt[..1]);
            if stop_read.status != silly_transport::IoStatus.WouldBlock {
                draining = true;
                let now_ms = silly_transport::monotonic_ms().count;
                if has_drain_timeout { drain_deadline_ms = now_ms + cfg.graceful_shutdown_timeout_ms; }
                for i in conn_table.slots.len {
                    if conn_table.slots[i].active {
                        h3_dispatch_goaway(conn_table.slots[i], target, now_ms, cfg.graceful_shutdown_timeout_ms);
                    }
                }
            }
        }
        quic_recv_and_dispatch(cfg, provider, ring, conn_table, h3_cfg,
            pkt, out_pkt, peer, local, ev_data, ev_meta, quota, draining, last_conn_id);
        let _ = silly_quic_provider::provider_handle_expiry(provider);
        if conn_table.active_count > 0 && last_conn_id > 0 {
            h3_flush_conn_pkts(target, last_conn_id);
        }
        if draining && quic_drain_step(conn_table, target,
            silly_transport::monotonic_ms().count, drain_deadline_ms, has_drain_timeout) {
                break;
        }
        quic_poll_wait(cfg.stop_fd, cfg.udp_fd, draining, drain_deadline_ms, has_drain_timeout);
    }
    quic_zero_retry_ring(ring);
}
