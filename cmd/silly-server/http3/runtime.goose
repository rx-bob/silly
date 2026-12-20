namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import os;
import std;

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

fn quic_runtime_start(path: const u8[:], prepared: PreparedSite&) -> QuicRuntime {
    if !prepared.quic_enabled {
        return QuicRuntime {
        };
    }
    var addr_buf: u8[20] = [0; 20];
    fill_configured_v4(addr_buf, prepared.has_address, prepared.address, prepared.port as u16);
    let udp_fd = silly_quic::udp_open(addr_buf);
    if udp_fd < 0 {
        write_stderr(str(path, ": quic: udp_open failed on port ", prepared.port, " (error ", udp_fd, ")\n"));
        return QuicRuntime {
        };
    }
    let provider = silly_quic_provider::provider_create(
        prepared.tls_chain_path, prepared.tls_key_path, prepared.max_connections);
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
        port: bound_port,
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

fn quic_send_stateless_retry(udp_fd: i64, policy: http3::Http3HandshakePolicy,
    ring: http3::Http3RetryKeyRing&, version: i64, dcid: const u8[:], scid: const u8[:],
    peer: const u8[:], local: const u8[:], pkt_len: i64, now_ms: i64, out_pkt: u8[:]) -> i64 {
    if http3::h3_retry_key_rotation_due(ring, now_ms) {
        var new_secret: u8[32] = [0; 32];
        let _ = silly_quic::rand_bytes(new_secret);
        http3::h3_retry_key_rotate(ring, new_secret, now_ms);
    }
    var retry_scid: u8[16] = [0; 16];
    let _ = silly_quic::rand_bytes(retry_scid);
    var token_buf: u8[256] = [0; 256];
    let tok_len = silly_quic::generate_retry_token(ring.active_secret, version, peer,
        retry_scid, dcid, now_ms * 1000000, token_buf);
    if tok_len <= 0 {
        return 0;
    }
    let written = silly_quic::write_retry(version, scid, retry_scid, dcid,
        token_buf[..tok_len], out_pkt);
    if written > 0 && written <= policy.amp_limit * pkt_len {
        let _ = silly_quic::udp_send(udp_fd, out_pkt[..written], peer, local);
    }
    return 0;
}

fn quic_verify_and_accept(provider: silly_quic_provider::QuicEngineVtable,
    policy: http3::Http3HandshakePolicy, ring: http3::Http3RetryKeyRing, pkt: const u8[:],
    peer: const u8[:], local: const u8[:], version: i64, dcid: const u8[:], token: const u8[:],
    idle_timeout_ms: i64, now_ms: i64) -> i64 {
    var odcid: u8[20] = [0; 20];
    let timeout_ns = policy.retry_token_lifetime_ms * 1000000;
    let now_ns = now_ms * 1000000;
    var odcid_len = silly_quic::verify_retry_token(ring.active_secret, version, peer, dcid,
        token, timeout_ns, now_ns, odcid);
    if odcid_len < 0 && http3::h3_retry_key_prev_valid(ring, now_ms) {
        odcid_len = silly_quic::verify_retry_token(ring.prev_secret, version, peer, dcid,
            token, timeout_ns, now_ns, odcid);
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
    return silly_quic_provider::provider_accept_conn(provider, pkt, peer, local,
        odcid[..odcid_len], dcid, 1, params_i64);
}

fn quic_handle_new_initial(udp_fd: i64, provider: silly_quic_provider::QuicEngineVtable,
    policy: http3::Http3HandshakePolicy, ring: http3::Http3RetryKeyRing&, pkt: const u8[:],
    peer: const u8[:], local: const u8[:], idle_timeout_ms: i64, max_conns: i64,
    out_pkt: u8[:]) -> i64 {
    var meta: i64[8] = [0; 8];
    var dcid: u8[20] = [0; 20];
    var scid: u8[20] = [0; 20];
    var token: u8[256] = [0; 256];
    if silly_quic::decode_initial_hd(pkt, meta, dcid, scid, token) != 0 {
        return 0;
    }
    let now_ms = silly_transport::monotonic_ms().count;
    let action = http3::h3_handshake_classify_initial(policy, now_ms,
        silly_quic_provider::provider_handshake_count(provider),
        silly_quic_provider::provider_conn_count(provider), max_conns, true, meta[1], meta[4]);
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
        return silly_quic_provider::provider_accept_conn(provider, pkt, peer, local,
            dcid[..0], dcid[..0], 0, params_i64);
    }
    if action == http3::H3InitialAction.SendRetry {
        return quic_send_stateless_retry(udp_fd, policy, ring, meta[0], dcid[..meta[2]],
            scid[..meta[3]], peer, local, meta[1], now_ms, out_pkt);
    }
    return quic_verify_and_accept(provider, policy, ring, pkt, peer, local, meta[0],
        dcid[..meta[2]], token[..meta[4]], idle_timeout_ms, now_ms);
}

fn quic_poll_events(provider: silly_quic_provider::QuicEngineVtable, udp_fd: i64,
    conn_entry: H3ConnEntry&, h3_session: http3::H3ConnectionSession&, peer: const u8[:],
    local: const u8[:], out_pkt: u8[:], ev_data: u8[:], ev_meta: i64[:], last_conn_id: i64&) {
    var ev = silly_quic_provider::provider_poll_event(provider, ev_data, ev_meta);
    while ev > 0 {
        last_conn_id = ev_meta[0];
        if ev == silly_quic::QUIC_EV_CONN_OPEN {
            let io = H3IoTarget {
                provider: provider,
                udp_fd: udp_fd,
                conn_id: last_conn_id,
            };
            h3_dispatch_conn_open(conn_entry, h3_session, io, peer, local, out_pkt);
        } else if ev == silly_quic::QUIC_EV_CONN_CLOSE {
            if ev_meta[0] == conn_entry.conn_id {
                conn_entry.active = false;
            }
        } else if ev_meta[0] == conn_entry.conn_id {
            let ev_len = ev_meta[2];
            let target = H3DispatchTarget {
                provider: provider,
                udp_fd: udp_fd,
                peer: peer,
                local: local,
                out_pkt: out_pkt,
            };
            h3_dispatch_stream_event(conn_entry, h3_session, target, ev, ev_meta[1], ev_data[..ev_len]);
        }
        ev = silly_quic_provider::provider_poll_event(provider, ev_data, ev_meta);
    }
}

thread_fn quic_runtime_loop(udp_fd: i64, provider_handle: i64, stop_fd: i64, retry_flag: i64,
    amp_limit: i64, rtt_mult: i64, max_init_pkts: i64, max_handshakes: i64,
    retry_lifetime_ms: i64, idle_timeout_ms: i64, max_conns: i64) {
    let provider = silly_quic_provider::QuicEngineVtable {
        handle: provider_handle,
    };
    let policy = quic_build_handshake_policy(retry_flag, amp_limit, rtt_mult, max_init_pkts,
        max_handshakes, retry_lifetime_ms);
    var ring = quic_init_retry_ring(policy, silly_transport::monotonic_ms().count);
    var pkt: u8[2048] = [0; 2048];
    var out_pkt: u8[2048] = [0; 2048];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var ev_data: u8[4096] = [0; 4096];
    var ev_meta: i64[8] = [0; 8];
    var last_conn_id: i64 = 0;
    var conn_entry = H3ConnEntry {};
    var h3_session = http3::H3ConnectionSession {};
    var h3_drain = http3::H3DrainState {};
    let target = H3DispatchTarget {
        provider: provider,
        udp_fd: udp_fd,
        peer: peer,
        local: local,
        out_pkt: out_pkt,
    };
    while true {
        let stop_read = silly_transport::read(silly_transport::Descriptor {
            fd: stop_fd as i32
        }, pkt[..1]);
        if stop_read.status != silly_transport::IoStatus.WouldBlock {
            h3_dispatch_goaway(conn_entry, h3_session, h3_drain, target);
            break;
        }
        var did_work = false;
        var n = silly_quic::udp_recv(udp_fd, pkt, peer, local);
        while n > 0 {
            did_work = true;
            var cid = silly_quic_provider::provider_recv_existing(provider, pkt[..n], peer, local);
            if cid == silly_quic::QUIC_RECV_NEW_INITIAL {
                cid = quic_handle_new_initial(udp_fd, provider, policy, ring, pkt[..n], peer,
                    local, idle_timeout_ms, max_conns, out_pkt);
            }
            if cid > 0 {
                last_conn_id = cid;
                h3_flush_conn_pkts(target, cid);
            }
            quic_poll_events(provider, udp_fd, conn_entry, h3_session, peer, local,
                out_pkt, ev_data, ev_meta, last_conn_id);
            if last_conn_id > 0 {
                h3_flush_conn_pkts(target, last_conn_id);
            }
            n = silly_quic::udp_recv(udp_fd, pkt, peer, local);
        }
        let _ = silly_quic_provider::provider_handle_expiry(provider);
        if conn_entry.active && last_conn_id > 0 {
            h3_flush_conn_pkts(target, last_conn_id);
        }
        if !did_work {
            sleep_ms(5);
        }
    }
    quic_zero_retry_ring(ring);
}
