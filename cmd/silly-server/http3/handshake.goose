namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import http3.dispatch;
import quic.provider;

struct QuicInitialHeader {
    version: i64,
    dcid: const u8[:],
    scid: const u8[:],
    token: const u8[:],
    pkt_len: i64,
    now_ms: i64,
}

struct QuicInitialBudget {
    idle_timeout_ms: i64,
    max_conns: i64,
    draining: bool,
}

fn quic_build_handshake_policy(
    retry_flag: i64,
    amp_limit: i64,
    rtt_mult: i64,
    max_init_pkts: i64,
    max_handshakes: i64,
    retry_lifetime_ms: i64,
) -> http3::Http3HandshakePolicy {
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
    budget: QuicInitialBudget,
) -> i64 {
    if budget.draining || silly_quic_provider::provider_conn_count(target.provider) >= budget.max_conns {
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
        max_conns: budget.max_conns,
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
            budget.idle_timeout_ms,
            http3::h3_handshake_effective_timeout_ms(policy, budget.idle_timeout_ms, 333),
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
    return quic_verify_and_accept(target, policy, ring, pkt, hdr, budget.idle_timeout_ms);
}
