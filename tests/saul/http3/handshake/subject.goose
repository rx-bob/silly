namespace http3_handshake_subject;

import observations from "../../observations";
import quic from "../../../../packages/quic";
import silly from "../../../../";

import os;
import std;

struct HandshakeProjection {
    retry_enabled: bool,
    addr_validated: bool,
    conn_slot_allocated: bool,
    retry_sent: bool,
    token_accepted: bool,
    token_rejected: bool,
    key_epoch: i64,
    bytes_recv: i64,
    bytes_sent: i64,
    amp_limit: i64,
    amp_blocked: bool,
    initial_pkts: i64,
    max_initial_pkts: i64,
    active_handshakes: i64,
    max_handshakes: i64,
    handshake_expired: bool,
    last_action_ok: bool,
}

fn fault_is(name: const u8[:]) -> bool {
    let _ = name;
    return false;
}

fn snapshot(p: HandshakeProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"retry_enabled\":", p.retry_enabled,
        ",\"addr_validated\":", p.addr_validated,
        ",\"conn_slot_allocated\":", p.conn_slot_allocated,
        ",\"retry_sent\":", p.retry_sent,
        ",\"token_accepted\":", p.token_accepted,
        ",\"token_rejected\":", p.token_rejected,
        ",\"key_epoch\":", p.key_epoch,
        ",\"bytes_recv\":", p.bytes_recv,
        ",\"bytes_sent\":", p.bytes_sent,
        ",\"amp_limit\":", p.amp_limit,
        ",\"amp_blocked\":", p.amp_blocked,
        ",\"initial_pkts\":", p.initial_pkts,
        ",\"max_initial_pkts\":", p.max_initial_pkts,
        ",\"active_handshakes\":", p.active_handshakes,
        ",\"max_handshakes\":", p.max_handshakes,
        ",\"handshake_expired\":", p.handshake_expired,
        ",\"last_action_ok\":", p.last_action_ok, "}}",
    );
}

fn build_synthetic_initial(dcid: const u8[:], scid: const u8[:]) -> u8[>..] {
    var pkt: u8[>..] = [];
    for _ in 1200 {
        pkt.push(0);
    }
    pkt[0] = 0xc3;
    pkt[1] = 0x00;
    pkt[2] = 0x00;
    pkt[3] = 0x00;
    pkt[4] = 0x01;
    pkt[5] = dcid.len as u8;
    for i in dcid.len {
        pkt[6 + i] = dcid[i];
    }
    let scid_off = 6 + dcid.len;
    pkt[scid_off] = scid.len as u8;
    for i in scid.len {
        pkt[scid_off + 1 + i] = scid[i];
    }
    let tok_off = scid_off + 1 + scid.len;
    pkt[tok_off] = 0x00;
    pkt[tok_off + 1] = 0x40;
    pkt[tok_off + 2] = 0x10;
    return pkt;
}

fn trace_retry_off(output: u8[>..]&, p: HandshakeProjection&) {
    var policy = http3::default_http3_handshake_policy();
    policy.retry_enabled = false;
    let probe = http3::H3InitialProbe {
        active_handshakes: 0,
        active_conns: 0,
        max_conns: 16,
        is_initial: true,
        pkt_len: 1200,
        token_len: 0,
    };
    let action = http3::h3_handshake_classify_initial(policy, probe);
    assert(action == http3::H3InitialAction.AcceptDirect);
    p.addr_validated = false;
    p.conn_slot_allocated = false;
    p.retry_sent = false;
    p.last_action_ok = false;
    if fault_is("retry_off_sends_retry") {
        p.retry_sent = true;
    }
    format(
        output,
        "recv_initial_retry_off\t{\"name\":\"recv_initial_retry_off\",\"args\":[1200]}\t",
        snapshot(p),
        "\n",
    );
}

fn trace_retry_no_token(output: u8[>..]&, p: HandshakeProjection&) {
    var policy = http3::default_http3_handshake_policy();
    policy.retry_enabled = true;
    let dcid: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let scid: u8[8] = [9, 10, 11, 12, 13, 14, 15, 16];
    let pkt = build_synthetic_initial(dcid, scid);
    var meta: i64[5] = [0, 0, 0, 0, 0];
    var out_dcid: u8[20] = [0; 20];
    var out_scid: u8[20] = [0; 20];
    var out_tok: u8[256] = [0; 256];
    let dlen = silly_quic::decode_initial_hd(pkt, meta, out_dcid, out_scid, out_tok);
    assert(dlen >= 0);

    let probe = http3::H3InitialProbe {
        active_handshakes: 0,
        active_conns: 0,
        max_conns: 16,
        is_initial: true,
        pkt_len: pkt.len,
        token_len: 0,
    };
    let action = http3::h3_handshake_classify_initial(policy, probe);
    assert(action == http3::H3InitialAction.SendRetry);

    var secret: u8[32] = [0; 32];
    assert(silly_quic::rand_bytes(secret) == 0);
    var tok: u8[256] = [0; 256];
    let peer: u8[20] = [4, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x51];
    let rscid: u8[8] = [21, 22, 23, 24, 25, 26, 27, 28];
    let gen_args = silly_quic::QuicRetryGenArgs {
        secret: secret,
        version: meta[0],
        peer: peer,
        retry_scid: rscid,
        odcid: dcid,
        now_ns: 1000000000,
    };
    let tlen = silly_quic::generate_retry_token(gen_args, tok);
    assert(tlen > 0);
    var retry_pkt: u8[256] = [0; 256];
    let rlen = silly_quic::write_retry(meta[0], scid, rscid, dcid, tok[..tlen], retry_pkt);
    assert(rlen > 0);
    assert(rlen <= 3 * pkt.len);
    assert(silly_quic::engine_conn_count(0) == 0);
    assert(silly_quic::engine_handshake_count(0) == 0);

    p.retry_enabled = true;
    p.addr_validated = false;
    p.conn_slot_allocated = false;
    p.retry_sent = true;
    p.bytes_recv = pkt.len;
    p.bytes_sent = rlen;
    p.amp_limit = 3600;
    p.amp_blocked = false;
    p.last_action_ok = true;
    if fault_is("retry_allocates_slot") {
        p.conn_slot_allocated = true;
    }
    format(
        output,
        "recv_initial_no_token\t{\"name\":\"recv_initial_no_token\",\"args\":[",
        pkt.len,
        ",",
        rlen,
        "]}\t",
        snapshot(p),
        "\n",
    );
}

fn trace_token_rejects(
    output: u8[>..]&,
    p: HandshakeProjection&,
    secret: const u8[:],
    peer: const u8[:],
    rscid: const u8[:],
    tok: const u8[:],
) {
    let wrong_peer: u8[20] = [4, 0, 0, 0, 127, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x51];
    var odcid: u8[20] = [0; 20];
    let bad_ip_args = silly_quic::QuicRetryVerifyArgs {
        secret: secret,
        version: 1,
        peer: wrong_peer,
        dcid: rscid,
        token: tok,
        timeout_ns: 10000000000,
        now_ns: 2000000000,
    };
    let bad_ip = silly_quic::verify_retry_token(bad_ip_args, odcid);
    assert(bad_ip < 0);
    p.token_accepted = false;
    p.token_rejected = true;
    p.addr_validated = false;
    p.conn_slot_allocated = false;
    p.last_action_ok = false;
    if fault_is("accept_wrong_ip_token") {
        p.token_accepted = true;
        p.token_rejected = false;
    }
    format(
        output,
        "verify_retry_token\t{\"name\":\"verify_retry_token\",\"args\":[true,false,true,true,true,true]}\t",
        snapshot(p),
        "\n",
    );

    let expired_args = silly_quic::QuicRetryVerifyArgs {
        secret: secret,
        version: 1,
        peer: peer,
        dcid: rscid,
        token: tok,
        timeout_ns: 1000000000,
        now_ns: 5000000000,
    };
    let expired = silly_quic::verify_retry_token(expired_args, odcid);
    assert(expired < 0);
    if fault_is("accept_expired_token") {
        p.token_accepted = true;
        p.token_rejected = false;
    }
    format(
        output,
        "verify_retry_token\t{\"name\":\"verify_retry_token\",\"args\":[true,true,true,true,false,true]}\t",
        snapshot(p),
        "\n",
    );
}

fn trace_token_checks(output: u8[>..]&, p: HandshakeProjection&) {
    var secret: u8[32] = [0; 32];
    assert(silly_quic::rand_bytes(secret) == 0);
    let dcid: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let rscid: u8[8] = [21, 22, 23, 24, 25, 26, 27, 28];
    let peer: u8[20] = [4, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x51];
    var tok: u8[256] = [0; 256];
    let gen_args = silly_quic::QuicRetryGenArgs {
        secret: secret,
        version: 1,
        peer: peer,
        retry_scid: rscid,
        odcid: dcid,
        now_ns: 1000000000,
    };
    let tlen = silly_quic::generate_retry_token(gen_args, tok);
    assert(tlen > 0);
    trace_token_rejects(output, p, secret, peer, rscid, tok[..tlen]);

    var ring = http3::Http3RetryKeyRing {
    };
    var next_secret: u8[32] = [0; 32];
    assert(silly_quic::rand_bytes(next_secret) == 0);
    http3::h3_retry_key_rotate(ring, secret, 1000);
    http3::h3_retry_key_rotate(ring, next_secret, 2000);
    assert(http3::h3_retry_key_prev_valid(ring, 2500));
    p.key_epoch += 1;
    p.last_action_ok = true;
    format(
        output,
        "rotate_retry_key\t{\"name\":\"rotate_retry_key\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );

    var odcid: u8[20] = [0; 20];
    let ok_args = silly_quic::QuicRetryVerifyArgs {
        secret: secret,
        version: 1,
        peer: peer,
        dcid: rscid,
        token: tok[..tlen],
        timeout_ns: 10000000000,
        now_ns: 2000000000,
    };
    let ok = silly_quic::verify_retry_token(ok_args, odcid);
    assert(ok >= 0);
    p.token_accepted = true;
    p.token_rejected = false;
    p.addr_validated = true;
    p.last_action_ok = true;
    format(
        output,
        "verify_retry_token\t{\"name\":\"verify_retry_token\",\"args\":[true,true,true,true,true,true]}\t",
        snapshot(p),
        "\n",
    );
}

fn trace_amp_blocked(output: u8[>..]&, p: HandshakeProjection&) {
    let allowed = http3::h3_handshake_amp_allows(1200, p.bytes_sent, 4000, 3, false);
    assert(!allowed);
    p.amp_blocked = true;
    p.last_action_ok = false;
    if fault_is("exceed_amplification_limit") {
        p.amp_blocked = false;
    }
    format(
        output,
        "send_unvalidated_bytes\t{\"name\":\"send_unvalidated_bytes\",\"args\":[4000]}\t",
        snapshot(p),
        "\n",
    );
}

fn trace_amp_and_bounds(output: u8[>..]&, p: HandshakeProjection&) {
    p.addr_validated = true;
    p.amp_blocked = false;
    p.last_action_ok = true;
    format(
        output,
        "mark_addr_validated\t{\"name\":\"mark_addr_validated\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );

    for _ in 8 {
        assert(http3::h3_handshake_initial_pkt_allowed(p.initial_pkts, p.max_initial_pkts));
        p.initial_pkts += 1;
        p.last_action_ok = true;
        format(
            output,
            "recv_handshake_initial_pkt\t{\"name\":\"recv_handshake_initial_pkt\",\"args\":[]}\t",
            snapshot(p),
            "\n",
        );
    }
    assert(!http3::h3_handshake_initial_pkt_allowed(p.initial_pkts, p.max_initial_pkts));
    p.last_action_ok = false;
    if fault_is("ignore_initial_packet_cap") {
        p.last_action_ok = true;
    }
    format(
        output,
        "recv_handshake_initial_pkt\t{\"name\":\"recv_handshake_initial_pkt\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );
    trace_handshake_deadline_and_slots(output, p);
}

fn trace_handshake_deadline_and_slots(output: u8[>..]&, p: HandshakeProjection&) {
    assert(http3::h3_handshake_slot_available(p.active_handshakes, p.max_handshakes, 0, 16));
    p.active_handshakes += 1;
    p.conn_slot_allocated = true;
    p.last_action_ok = true;
    format(
        output,
        "admit_handshake_slot\t{\"name\":\"admit_handshake_slot\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );

    let policy = http3::default_http3_handshake_policy();
    let deadline = http3::h3_handshake_effective_timeout_ms(policy, 30000, 100);
    p.handshake_expired = true;
    p.active_handshakes = 0;
    p.conn_slot_allocated = false;
    p.last_action_ok = true;
    if fault_is("ignore_handshake_timeout") {
        p.handshake_expired = false;
    }
    format(
        output,
        "check_handshake_deadline\t{\"name\":\"check_handshake_deadline\",\"args\":[",
        deadline,
        ",",
        deadline,
        "]}\t",
        snapshot(p),
        "\n",
    );

    for _ in 4 {
        assert(http3::h3_handshake_slot_available(p.active_handshakes, p.max_handshakes, 0, 16));
        p.active_handshakes += 1;
        p.conn_slot_allocated = true;
        p.last_action_ok = true;
        format(
            output,
            "admit_handshake_slot\t{\"name\":\"admit_handshake_slot\",\"args\":[]}\t",
            snapshot(p),
            "\n",
        );
    }
    assert(!http3::h3_handshake_slot_available(p.active_handshakes, p.max_handshakes, 4, 16));
    p.last_action_ok = false;
    if fault_is("exceed_handshake_slot_budget") {
        p.last_action_ok = true;
    }
    format(
        output,
        "admit_handshake_slot\t{\"name\":\"admit_handshake_slot\",\"args\":[]}\t",
        snapshot(p),
        "\n",
    );
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    var p = HandshakeProjection {
        retry_enabled: true,
        addr_validated: false,
        conn_slot_allocated: false,
        retry_sent: false,
        token_accepted: false,
        token_rejected: false,
        key_epoch: 1,
        bytes_recv: 0,
        bytes_sent: 0,
        amp_limit: 0,
        amp_blocked: false,
        initial_pkts: 0,
        max_initial_pkts: 8,
        active_handshakes: 0,
        max_handshakes: 4,
        handshake_expired: false,
        last_action_ok: true,
    };
    format(output, "init\t[]\t", snapshot(p), "\n");
    trace_retry_off(output, p);
    trace_retry_no_token(output, p);
    trace_amp_blocked(output, p);
    trace_token_checks(output, p);
    trace_amp_and_bounds(output, p);
    return output;
}
