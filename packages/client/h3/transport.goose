namespace h3_session_pool;

const H3_TOKEN_BIT: i64 = 1 << 60;
const H3_MAX_REQUESTS: i64 = 128;

const QUIC_EV_CONN_OPEN: i64 = 1;
const QUIC_EV_STREAM_DATA: i64 = 2;
const QUIC_EV_STREAM_FIN: i64 = 3;
const QUIC_EV_STREAM_RESET: i64 = 4;
const QUIC_EV_CONN_CLOSE: i64 = 6;
const QUIC_EV_MAX_STREAMS_BIDI: i64 = 12;
const QUIC_EV_ECN_CE: i64 = 13;

extern fn silly_client_quic_engine_new(verify_peer: i64, ca_file: const u8[:], max_conns: i64) -> i64;

extern fn silly_client_quic_engine_free(eng: i64);

extern fn silly_client_quic_conn_open(eng: i64, sni_host: const u8[:], peer20: const u8[:],
    local20: const u8[:], meta_i64: i64[:]) -> i64;

extern fn silly_client_quic_conn_recv(eng: i64, conn_id: i64, pkt: const u8[:],
    peer20: const u8[:], local20: const u8[:], ecn: i64, ecn_enabled: i64) -> i64;

extern fn silly_client_quic_conn_write_pkt(eng: i64, conn_id: i64, out_pkt: u8[:],
    out_meta: i64[:]) -> i64;

extern fn silly_client_quic_open_bidi_stream(eng: i64, conn_id: i64) -> i64;

extern fn silly_client_quic_open_uni_stream(eng: i64, conn_id: i64) -> i64;

extern fn silly_client_quic_write_stream(eng: i64, conn_id: i64, stream_id: i64,
    data: const u8[:], fin: i64, out_pkt: u8[:], out_meta: i64[:]) -> i64;

extern fn silly_client_quic_shutdown_stream(eng: i64, conn_id: i64, stream_id: i64, app_err: i64) -> i64;

extern fn silly_client_quic_close_conn(eng: i64, conn_id: i64, app_err: i64, out_pkt: u8[:]) -> i64;

extern fn silly_client_quic_handle_expiry(eng: i64) -> i64;

extern fn silly_client_quic_poll_event(eng: i64, meta_i64: i64[:], out_data: u8[:]) -> i64;

extern fn silly_client_quic_udp_open_client(peer_addr20: const u8[:], ecn_enabled: i64) -> i64;

extern fn silly_client_quic_udp_recv_ecn(fd: i64, buf: u8[:], peer20: u8[:],
    local20: u8[:], out_ecn: i64[:]) -> i64;

extern fn silly_client_quic_udp_send_ecn(fd: i64, buf: const u8[:], peer20: const u8[:],
    ecn: i64, last_ecn_io: i64[:]) -> i64;

struct H3RuntimeStats {
    fallback_requests: i64 = 0,
    ecn_ce_events: i64 = 0,
    sessions_opened: i64 = 0,
    requests_started: i64 = 0,
}

struct H3RequestSlot {
    active: bool = false,
    session_id: i64 = -1,
    stream_id: i64 = -1,
    headers_sent: bool = false,
    body_fin_sent: bool = false,
    pre_commit_safe: bool = true,
    body_bytes_sent: i64 = 0,
    fail_reason: H3FallbackReason = H3FallbackReason.None,
    needs_fallback: bool = false,
    delegated_native_token: i64 = 0,
    headers_ready: bool = false,
    status: i64 = 0,
    pending_headers: u8[..16384] = [],
    pending_body: u8[..16384] = [],
    decoder: H3ResponseStreamDecoder = h3_resp_decoder_new(-1, 65536),
    read_offset: i64 = 0,
}

struct H3Runtime {
    epoch: i64 = 0,
    engine: i64 = 0,
    verify_peer: i64 = 1,
    ca_file: u8[..512] = [],
    table: H3SessionTable = h3_session_table_new(),
    sess_conns: i64[64] = [-1; 64],
    sess_fds: i64[64] = [-1; 64],
    sess_last_ecn: i64[64] = [0; 64],
    sess_peer20: u8[1280] = [0; 1280],
    sess_ctrl: http3_wire::Http3ControlState[64] = [http3_wire::Http3ControlState {
    }; 64],
    sess_uni: H3PeerUniStream[64] = [h3_peer_uni_stream_new(0, 65536); 64],
    reqs: H3RequestSlot[128] = [H3RequestSlot {
    }; 128],
    stats: H3RuntimeStats = H3RuntimeStats {
    },
}

fn h3_runtime_new(epoch: i64, verify_peer: i64, ca_file: const u8[:]) -> H3Runtime {
    var rt = H3Runtime {
        epoch: epoch,
        engine: silly_client_quic_engine_new(verify_peer, ca_file, H3_MAX_SESSIONS),
        verify_peer: verify_peer,
    };
    if ca_file.len > 0 && ca_file.len <= 512 {
        rt.ca_file.append(ca_file);
    }
    return rt;
}

fn h3_runtime_free(rt: H3Runtime&) {
    if rt.engine > 0 {
        silly_client_quic_engine_free(rt.engine);
        rt.engine = 0;
    }
}

fn h3_is_token(token: i64) -> bool {
    return (token & H3_TOKEN_BIT) != 0;
}

fn h3_token_index(token: i64) -> i64 {
    return token & (H3_TOKEN_BIT - 1);
}

fn h3_find_session_by_conn(rt: H3Runtime&, conn_id: i64) -> i64 {
    for i in 0..H3_MAX_SESSIONS {
        if rt.sess_conns[i] == conn_id && rt.table.slots[i].state != H3SessionState.Free {
            return i;
        }
    }
    return -1;
}

fn h3_find_req_by_stream(rt: H3Runtime&, sess_id: i64, stream_id: i64) -> i64 {
    for i in 0..H3_MAX_REQUESTS {
        if rt.reqs[i].active && rt.reqs[i].session_id == sess_id && rt.reqs[i].stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn h3_maybe_trigger_fallback(rt: H3Runtime&, req_idx: i64, reason: H3FallbackReason) {
    if rt.reqs[req_idx].delegated_native_token != 0 || rt.reqs[req_idx].needs_fallback {
        return;
    }
    rt.reqs[req_idx].fail_reason = reason;
    if !rt.reqs[req_idx].headers_ready && h3_fallback_allowed(
        rt.reqs[req_idx].pre_commit_safe, rt.reqs[req_idx].body_bytes_sent, reason) {
            rt.reqs[req_idx].needs_fallback = true;
            rt.stats.fallback_requests += 1;
        } else {
            rt.reqs[req_idx].decoder.phase = H3RespPhase.Failed;
        }
}

fn h3_send_outbound(rt: H3Runtime&, sess_id: i64) {
    let conn_id = rt.sess_conns[sess_id];
    let fd = rt.sess_fds[sess_id];
    if conn_id < 0 || fd < 0 {
        return;
    }
    var pkt: u8[1500] = [0; 1500];
    var meta: i64[2] = [0, 0];
    var peer20: u8[20] = [0; 20];
    let base = sess_id * 20;
    for i in 0..20 {
        peer20[i] = rt.sess_peer20[base + i];
    }
    for _ in 0..32 {
        let n = silly_client_quic_conn_write_pkt(rt.engine, conn_id, pkt, meta);
        if n <= 0 {
            break;
        }
        var last_ecn: i64[1] = [rt.sess_last_ecn[sess_id]];
        let _ = silly_client_quic_udp_send_ecn(fd, pkt[..n], peer20, meta[0], last_ecn);
        rt.sess_last_ecn[sess_id] = last_ecn[0];
    }
}

fn h3_recv_udp(rt: H3Runtime&) {
    var buf: u8[2048] = [0; 2048];
    var peer20: u8[20] = [0; 20];
    var local20: u8[20] = [0; 20];
    var ecn_out: i64[1] = [0];
    for i in 0..H3_MAX_SESSIONS {
        let fd = rt.sess_fds[i];
        let conn_id = rt.sess_conns[i];
        if fd < 0 || conn_id < 0 || rt.table.slots[i].state == H3SessionState.Dead {
            continue;
        }
        for _ in 0..32 {
            let n = silly_client_quic_udp_recv_ecn(fd, buf, peer20, local20, ecn_out);
            if n <= 0 {
                break;
            }
            let _ = silly_client_quic_conn_recv(rt.engine, conn_id, buf[..n], peer20, local20, ecn_out[0], 1);
        }
    }
}

fn h3_on_conn_open(rt: H3Runtime&, sess_id: i64) {
    rt.table.slots[sess_id].state = H3SessionState.Ready;
    let conn_id = rt.sess_conns[sess_id];
    var pkt: u8[1500] = [0; 1500];
    var meta: i64[2] = [0, 0];
    let ctrl_sid = silly_client_quic_open_uni_stream(rt.engine, conn_id);
    if ctrl_sid >= 0 {
        var cbuf: u8[>..] = [];
        h3_encode_client_control_stream(http3_wire::Http3Settings {
        }, cbuf);
        let _ = silly_client_quic_write_stream(rt.engine, conn_id, ctrl_sid, cbuf, 0, pkt, meta);
    }
    let enc_sid = silly_client_quic_open_uni_stream(rt.engine, conn_id);
    if enc_sid >= 0 {
        var ebuf: u8[>..] = [];
        h3_encode_qpack_stream_header(0x02, ebuf);
        let _ = silly_client_quic_write_stream(rt.engine, conn_id, enc_sid, ebuf, 0, pkt, meta);
    }
    let dec_sid = silly_client_quic_open_uni_stream(rt.engine, conn_id);
    if dec_sid >= 0 {
        var dbuf: u8[>..] = [];
        h3_encode_qpack_stream_header(0x03, dbuf);
        let _ = silly_client_quic_write_stream(rt.engine, conn_id, dec_sid, dbuf, 0, pkt, meta);
    }
}

fn h3_on_stream_data(rt: H3Runtime&, sess_id: i64, sid: i64, data: u8[:], fin: bool) {
    var qpack = http3_qpack::QpackDecoder {
    };
    var qtbl = http3_qpack::QpackDynamicTable {
    };
    if (sid & 3) == 3 {
        if rt.sess_uni[sess_id].stream_id != (sid as u64) {
            rt.sess_uni[sess_id] = h3_peer_uni_stream_new(sid as u64, 65536);
        }
        let _ = h3_peer_uni_stream_feed(rt.sess_uni[sess_id], rt.sess_ctrl[sess_id],
            qpack, qtbl, data);
        return;
    }
    let ridx = h3_find_req_by_stream(rt, sess_id, sid);
    if ridx < 0 {
        return;
    }
    var out = H3ResponseOutput {
    };
    let ok = h3_resp_decoder_feed(rt.reqs[ridx].decoder, qpack, qtbl,
        data, out);
    if rt.reqs[ridx].decoder.phase == H3RespPhase.InBody || rt.reqs[ridx].decoder.phase == H3RespPhase.Done {
        rt.reqs[ridx].headers_ready = true;
    }
    if !ok {
        h3_maybe_trigger_fallback(rt, ridx, H3FallbackReason.PreHeaderReset);
    }
}

fn h3_poll_events(rt: H3Runtime&) {
    var meta: i64[8] = [0; 8];
    var data: u8[4096] = [0; 4096];
    for _ in 0..128 {
        let ev = silly_client_quic_poll_event(rt.engine, meta, data);
        if ev <= 0 {
            break;
        }
        let sess_id = h3_find_session_by_conn(rt, meta[0]);
        if sess_id < 0 {
            continue;
        }
        if ev == QUIC_EV_CONN_OPEN {
            h3_on_conn_open(rt, sess_id);
        } else if ev == QUIC_EV_STREAM_DATA {
            h3_on_stream_data(rt, sess_id, meta[1], data[..meta[2]], false);
        } else if ev == QUIC_EV_STREAM_FIN {
            h3_on_stream_data(rt, sess_id, meta[1], "", true);
        } else if ev == QUIC_EV_STREAM_RESET {
            let ridx = h3_find_req_by_stream(rt, sess_id, meta[1]);
            if ridx >= 0 {
                h3_maybe_trigger_fallback(rt, ridx, H3FallbackReason.PreHeaderReset);
            }
        } else if ev == QUIC_EV_MAX_STREAMS_BIDI {
            rt.table.slots[sess_id].peer_max_bidi = meta[1];
        } else if ev == QUIC_EV_ECN_CE {
            rt.stats.ecn_ce_events += 1;
        } else if ev == QUIC_EV_CONN_CLOSE {
            rt.table.slots[sess_id].state = H3SessionState.Dead;
            for r in 0..H3_MAX_REQUESTS {
                if rt.reqs[r].active && rt.reqs[r].session_id == sess_id {
                    h3_maybe_trigger_fallback(rt, r, H3FallbackReason.HandshakeFailure);
                }
            }
        }
    }
}

fn h3_flush_requests(rt: H3Runtime&) {
    var pkt: u8[1500] = [0; 1500];
    var meta: i64[2] = [0, 0];
    for i in 0..H3_MAX_REQUESTS {
        if !rt.reqs[i].active || rt.reqs[i].needs_fallback || rt.reqs[i].delegated_native_token != 0 {
            continue;
        }
        let sid = rt.reqs[i].session_id;
        if sid < 0 || rt.table.slots[sid].state != H3SessionState.Ready {
            continue;
        }
        let conn_id = rt.sess_conns[sid];
        if rt.reqs[i].stream_id < 0 {
            rt.reqs[i].stream_id = silly_client_quic_open_bidi_stream(rt.engine, conn_id);
            if rt.reqs[i].stream_id < 0 {
                continue;
            }
            rt.reqs[i].decoder = h3_resp_decoder_new(rt.reqs[i].stream_id, 65536);
        }
        if !rt.reqs[i].headers_sent && rt.reqs[i].pending_headers.len > 0 {
            var fin: i64 = 0;
            if rt.reqs[i].pending_body.len == 0 {
                fin = 1;
            }
            let _ = silly_client_quic_write_stream(rt.engine, conn_id, rt.reqs[i].stream_id,
                rt.reqs[i].pending_headers, fin, pkt, meta);
            rt.reqs[i].headers_sent = true;
            rt.reqs[i].body_fin_sent = fin == 1;
        }
        if rt.reqs[i].headers_sent && !rt.reqs[i].body_fin_sent && rt.reqs[i].pending_body.len > 0 {
            var df: u8[>..] = [];
            let _ = h3_encode_data_frame(rt.reqs[i].pending_body, df);
            let _ = silly_client_quic_write_stream(rt.engine, conn_id, rt.reqs[i].stream_id,
                df, 1, pkt, meta);
            rt.reqs[i].body_bytes_sent += rt.reqs[i].pending_body.len;
            rt.reqs[i].pending_body.clear();
            rt.reqs[i].body_fin_sent = true;
        }
    }
}

fn h3_drive_io(rt: H3Runtime&, now_ms: i64) {
    if rt.engine <= 0 {
        return;
    }
    h3_recv_udp(rt);
    let _ = silly_client_quic_handle_expiry(rt.engine);
    h3_poll_events(rt);
    h3_flush_requests(rt);
    for i in 0..H3_MAX_SESSIONS {
        if rt.table.slots[i].state != H3SessionState.Free && rt.table.slots[i].state != H3SessionState.Dead {
            h3_send_outbound(rt, i);
        }
    }
    let _ = h3_session_expire_idle(rt.table, now_ms);
}

fn h3_snapshot(rt: H3Runtime&, token: i64) -> i64, i64, bool, i64 {
    let idx = h3_token_index(token);
    if idx < 0 || idx >= H3_MAX_REQUESTS || !rt.reqs[idx].active {
        return -1, 0, false, 0;
    }
    let req = rt.reqs[idx];
    if req.delegated_native_token != 0 {
        return 2, 0, false, req.delegated_native_token;
    }
    if req.needs_fallback {
        return 3, 0, false, 0;
    }
    if req.decoder.phase == H3RespPhase.Failed {
        return -1, 0, false, 0;
    }
    if req.headers_ready {
        let done = req.decoder.phase == H3RespPhase.Done;
        return 1, req.status, done, 0;
    }
    return 0, 0, false, 0;
}
