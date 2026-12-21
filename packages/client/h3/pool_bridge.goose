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
            return out;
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
            return out;
        }
        out.host.append(auth[..hlen]);
    }
    if colon >= 0 {
        let p = h3_parse_u16(auth[colon + 1..]);
        if p < 0 {
            return out;
        }
        out.port = p;
    }
    let plan = silly_transport::resolve_endpoints(out.host, out.port as i32, true);
    if !plan.ready || plan.endpoints.len == 0 {
        return out;
    }
    for i in 0..20 {
        out.peer20[i] = plan.endpoints[0].address[i];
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
