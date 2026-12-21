namespace h3_session_pool;

import transport;

extern fn silly_client_tunnel_pool_info(epoch: i64, pool_id: i64, fields: i64[:], weights: i64[:],
    leases: i64[:]) -> i64;

extern fn silly_client_tunnel_pool_reserve(epoch: i64, pool_id: i64, lease_fields: i64[:],
    cursor_fields: i64[:], url_out: u8[:], unix_out: u8[:]) -> i64;

extern fn silly_client_tunnel_pool_grant(epoch: i64, pool_id: i64, lease_fields: i64[:]) -> i64;

extern fn silly_client_tunnel_pool_finish(epoch: i64, pool_id: i64, lease_fields: i64[:],
    event: i64) -> i64;

struct H3PoolLease {
    epoch: i64 = 0,
    pool_id: i64 = 0,
    fields: i64[5] = [-1, 0, 0, 0, 0],
}

struct H3ResolvedTarget {
    ok: bool = false,
    host: u8[..256] = [],
    port: i64 = 443,
    authority: u8[..272] = [],
    path: u8[..1024] = [],
    peer20: u8[20] = [0; 20],
}

fn h3_pool_lease_new(epoch: i64, pool_id: i64) -> H3PoolLease {
    return H3PoolLease {
        epoch: epoch,
        pool_id: pool_id,
        fields: [-1, 0, 0, 0, 0]
    };
}

fn h3_parse_u16(s: const u8[:]) -> i64 {
    if s.len == 0 || s.len > 5 {
        return -1;
    }
    var v: i64 = 0;
    for i in 0..s.len {
        let c = s[i];
        if c < '0' || c > '9' {
            return -1;
        }
        v = v * 10 + (c - '0');
    }
    if v >= 1 && v <= 65535 {
        return v;
    }
    return -1;
}

fn h3_parse_authority(auth: const u8[:], out: H3ResolvedTarget&) -> bool {
    var colon: i64 = -1;
    if auth[0] == '[' {
        var rb: i64 = -1;
        for i in 1..auth.len {
            if auth[i] == ']' {
                rb = i;
                break;
            }
        }
        if rb <= 1 || rb - 1 > 256 {
            return false;
        }
        out.host.append(auth[1..rb]);
        if rb + 1 < auth.len && auth[rb + 1] == ':' {
            colon = rb + 1;
        }
    } else {
        for i in 0..auth.len {
            if auth[i] == ':' {
                colon = i;
                break;
            }
        }
        var hlen = auth.len;
        if colon >= 0 {
            hlen = colon;
        }
        if hlen == 0 || hlen > 256 {
            return false;
        }
        out.host.append(auth[..hlen]);
    }
    if colon >= 0 {
        let p = h3_parse_u16(auth[colon + 1..]);
        if p < 0 {
            return false;
        }
        out.port = p;
    }
    return true;
}

fn h3_parse_target(url: const u8[:]) -> H3ResolvedTarget {
    var out = H3ResolvedTarget {
    };
    if url.len < 9 || url[..8] != "https://" {
        return out;
    }
    var pos: i64 = 8;
    var slash: i64 = url.len;
    for i in pos..url.len {
        if url[i] == '/' || url[i] == '?' {
            slash = i;
            break;
        }
    }
    let auth = url[pos..slash];
    if auth.len == 0 || auth.len > 272 {
        return out;
    }
    out.authority.append(auth);
    if slash < url.len && url.len - slash <= 1024 {
        out.path.append(url[slash..]);
    } else {
        out.path.append("/");
    }
    if !h3_parse_authority(auth, out) {
        return out;
    }
    let plan = silly_transport::resolve_endpoints(out.host, out.port as i32, true);
    if !plan.ready || plan.endpoints.len == 0 {
        return out;
    }
    let ep = plan.endpoints[0];
    out.peer20[0] = ep.family as u8;
    out.peer20[1] = ((out.port >> 8) & 255) as u8;
    out.peer20[2] = (out.port & 255) as u8;
    out.peer20[3] = 0;
    let alen: i64 = if ep.family == 6 {
        16
    } else {
        4
    };
    for i in 0..alen {
        out.peer20[4 + i] = ep.address[i];
    }
    out.ok = true;
    return out;
}

fn h3_pool_choose(mode: i64, weights: const i64[:], leases: const i64[:], tried: u64,
    cursor_member: i64, cursor_rem: i64) -> i64, i64, i64 {
        let n = weights.len;
        var best: i64 = -1;
        if mode == 1 {
            for i in 0..n {
                if ((tried >> (i as u64)) & 1) == 0 {
                    if best < 0 || leases[i] < leases[best] {
                        best = i;
                    }
                }
            }
            return best, cursor_member, cursor_rem;
        }
        var idx = 0;
        if cursor_member >= 0 && cursor_member < n {
            idx = cursor_member;
        }
        var rem = 1;
        if cursor_rem > 0 {
            rem = cursor_rem;
        } else if weights[idx] > 0 {
            rem = weights[idx];
        }
        for _ in 0..n {
            if ((tried >> (idx as u64)) & 1) == 0 {
                let next_rem = rem - 1;
                var next_m = (idx + 1) % n;
                if next_rem > 0 {
                    next_m = idx;
                }
                var next_r = 1;
                if next_rem > 0 {
                    next_r = next_rem;
                } else if weights[next_m] > 0 {
                    next_r = weights[next_m];
                }
                return idx, next_m, next_r;
            }
            idx = (idx + 1) % n;
            rem = 1;
            if weights[idx] > 0 {
                rem = weights[idx];
            }
        }
        return -1, cursor_member, cursor_rem;
    }

fn h3_pool_reserve(lease: H3PoolLease&, url_out: u8[..2048]&) -> bool {
    if lease.epoch == 0 || lease.pool_id <= 0 {
        return false;
    }
    var info: i64[5] = [0; 5];
    var weights: i64[64] = [0; 64];
    var leases: i64[64] = [0; 64];
    var ubuf: u8[2048] = [0; 2048];
    var xbuf: u8[256] = [0; 256];
    for _ in 0..16 {
        let count = silly_client_tunnel_pool_info(lease.epoch, lease.pool_id, info, weights, leases);
        if count <= 0 || count > 64 {
            return false;
        }
        let m, nm, nr = h3_pool_choose(info[0], weights[..count], leases[..count],
            lease.fields[1] as u64, info[2], info[3]);
        if m < 0 {
            return false;
        }
        var cur: i64[4] = [info[4], m, nm, nr];
        let res = silly_client_tunnel_pool_reserve(lease.epoch, lease.pool_id, lease.fields, cur, ubuf, xbuf);
        if res == 0 {
            continue;
        }
        if res < 0 || cur[1] > 0 {
            return false;
        }
        url_out.clear();
        if cur[0] > 0 {
            url_out.append(ubuf[..cur[0]]);
        }
        return true;
    }
    return false;
}

fn h3_pool_grant(lease: H3PoolLease&) -> bool {
    if lease.epoch == 0 || lease.pool_id <= 0 {
        return true;
    }
    return silly_client_tunnel_pool_grant(lease.epoch, lease.pool_id, lease.fields) > 0;
}

fn h3_pool_finish(lease: H3PoolLease&, event: i64) {
    if lease.epoch != 0 && lease.pool_id > 0 && lease.fields[4] == 0 {
        let _ = silly_client_tunnel_pool_finish(lease.epoch, lease.pool_id, lease.fields, event);
    }
}

fn h3_ca_hash(ca_file: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in ca_file {
        h = (h ^ b) * 1099511628211;
    }
    return h;
}

fn h3_get_engine(rt: H3Runtime&, verify_peer: i64, ca_file: const u8[:]) -> i64 {
    for i in 0..rt.engine_count {
        if rt.engines[i].verify_peer == verify_peer && rt.engines[i].ca_file[..] == ca_file {
            return rt.engines[i].engine;
        }
    }
    if rt.engine_count >= 8 {
        return 0;
    }
    let eng = silly_client_quic_engine_new(verify_peer, ca_file, H3_MAX_SESSIONS);
    if eng <= 0 {
        return 0;
    }
    let idx = rt.engine_count;
    rt.engines[idx] = H3EngineEntry {
        engine: eng,
        verify_peer: verify_peer
    };
    if ca_file.len > 0 && ca_file.len <= 512 {
        rt.engines[idx].ca_file.append(ca_file);
    }
    rt.engine_count += 1;
    return eng;
}

fn h3_close_session(rt: H3Runtime&, sess_id: i64) {
    if sess_id < 0 || sess_id >= H3_MAX_SESSIONS {
        return;
    }
    let eng = rt.sess_engines[sess_id];
    let conn_id = rt.sess_conns[sess_id];
    let fd = rt.sess_fds[sess_id];
    if eng > 0 && conn_id >= 0 && fd >= 0 {
        var pkt: u8[1500] = [0; 1500];
        let n = silly_client_quic_close_conn(eng, conn_id, 0, pkt);
        if n > 0 {
            var peer20: u8[20] = [0; 20];
            let base = sess_id * 20;
            for i in 0..20 {
                peer20[i] = rt.sess_peer20[base + i];
            }
            var last_ecn: i64[1] = [rt.sess_last_ecn[sess_id]];
            let _ = silly_client_quic_udp_send_ecn(fd, pkt[..n], peer20, 0, last_ecn);
        }
    }
    if fd >= 0 {
        let _ = silly_client_quic_udp_close(fd);
    }
    rt.sess_engines[sess_id] = 0;
    rt.sess_conns[sess_id] = -1;
    rt.sess_fds[sess_id] = -1;
}

fn h3_find_or_alloc_uni(rt: H3Runtime&, sess_id: i64, sid: u64) -> i64 {
    let base = sess_id * 3;
    for k in 0..3 {
        if rt.sess_uni[base + k].stream_id == sid && rt.sess_uni[base + k].has_type {
            return base + k;
        }
    }
    for k in 0..3 {
        if rt.sess_uni[base + k].stream_id == 0 {
            rt.sess_uni[base + k] = h3_peer_uni_stream_new(sid, 65536);
            return base + k;
        }
    }
    return -1;
}

struct H3OpenSessionParams {
    verify_peer: i64 = 1,
    ca_file: const u8[:] = "",
    ecn: bool = false,
    now_ms: i64 = 0,
}

fn h3_open_session(
    rt: H3Runtime&,
    sess_id: i64,
    target: H3ResolvedTarget,
    params: H3OpenSessionParams
) -> bool {
    if rt.sess_fds[sess_id] >= 0 {
        h3_close_session(rt, sess_id);
    }
    let eng = h3_get_engine(rt, params.verify_peer, params.ca_file);
    if eng <= 0 {
        return false;
    }
    let ecn_flag: i64 = if params.ecn {
        1
    } else {
        0
    };
    let fd = silly_client_quic_udp_open_client(target.peer20, ecn_flag);
    if fd < 0 {
        return false;
    }
    var local20: u8[20] = [0; 20];
    local20[0] = target.peer20[0];
    var conn_meta: i64[1] = [ecn_flag];
    let conn_id = silly_client_quic_conn_open(eng, target.host[..], target.peer20, local20, conn_meta);
    if conn_id < 0 {
        let _ = silly_client_quic_udp_close(fd);
        return false;
    }
    rt.table.slots[sess_id].state = H3SessionState.Connecting;
    rt.sess_engines[sess_id] = eng;
    rt.sess_conns[sess_id] = conn_id;
    rt.sess_fds[sess_id] = fd;
    rt.sess_last_ecn[sess_id] = 0;
    rt.sess_created_ms[sess_id] = params.now_ms;
    let base = sess_id * 20;
    for i in 0..20 {
        rt.sess_peer20[base + i] = target.peer20[i];
    }
    rt.sess_ctrl[sess_id] = http3_wire::Http3ControlState {
    };
    for k in 0..3 {
        rt.sess_uni[sess_id * 3 + k] = h3_peer_uni_stream_new(0, 65536);
    }
    rt.stats.sessions_opened += 1;
    return true;
}

fn h3_join_pool_url(target_url: u8[..2048]&, url: const u8[:]) {
    if url.len > 0 && target_url.len + url.len + 1 <= 2048 {
        let has_slash = target_url.len > 0 && target_url[target_url.len - 1] == '/';
        if has_slash && url[0] == '/' {
            target_url.append(url[1..]);
        } else if !has_slash && url[0] != '/' && url[0] != '?' {
            target_url.push('/');
            target_url.append(url);
        } else {
            target_url.append(url);
        }
    }
}

fn h3_take_info_chunk(resp_info: const u8[:], info_offset: i64&, raw: u8[:]) -> i64 {
    let off = info_offset;
    let total = resp_info.len;
    var end = off;
    while end + 3 < total {
        if resp_info[end] == '\r' && resp_info[end + 1] == '\n'
            && resp_info[end + 2] == '\r' && resp_info[end + 3] == '\n' {
                end += 4;
                break;
        }
        end += 1;
    }
    let n = end - off;
    for i in 0..n {
        raw[i] = resp_info[off + i];
    }
    info_offset = end;
    return n;
}
