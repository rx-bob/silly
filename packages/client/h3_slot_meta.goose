namespace silly_client;

import .h3.client_codec;
import .h3.pool_bridge;
import .h3.session_pool;
import .h3.transport;
import .http3_policy;
import .native;
import .proxy_types;
import .request;
import .types;
import transport;

const H3_TOKEN_BIT: i64 = 1 << 60;
const H3_MAX_REQUESTS: i64 = 128;
const H3_MAX_CLIENTS: i64 = 8;

struct H3SlotMeta {
    client: Client = Client {
    },
    url: u8[..2048] = [],
    method: u8[..32] = [],
    headers_raw: u8[..16384] = [],
    body_buf: u8[..16384] = [],
    ca_file: u8[..512] = [],
    correlation: u8[..128] = [],
    proxy_header: u8[..128] = [],
    decoding: ContentDecoding = ContentDecoding.Raw,
    body_mode: ClientBodyMode = ClientBodyMode.None,
    body_length: i64 = 0,
    capture_informational: bool = false,
    proxy_protocol: bool = false,
    tls_verify: UpstreamTlsVerify = UpstreamTlsVerify.Inherit,
    tls_cache: UpstreamTlsSessionCache = UpstreamTlsSessionCache {
    },
    http2: UpstreamHttp2Options = UpstreamHttp2Options {
    },
    http3: UpstreamHttp3Options = UpstreamHttp3Options {
    },
    expect: UpstreamExpect = UpstreamExpect.Inherit,
    expect_timeout_ms: i64 = -1,
    hops: i64 = 0,
    capture_proxy_timing: bool = false,
    capture_proxy_bytes: bool = false,
    capture_proxy_tls: bool = false,
    pool: i64 = 0,
    lease: h3_session_pool::H3PoolLease = h3_session_pool::H3PoolLease {
    },
    pool_granted: bool = false,
    pool_finished: bool = false,
    info_offset: i64 = 0,
    keepalive_ms: i64 = 30000,
}

struct H3ClientEntry {
    epoch: i64 = 0,
    policy: ResolvedUpstreamHttp3 = ResolvedUpstreamHttp3 {
    },
    verify_peer: i64 = 1,
    ca_file: u8[..512] = [],
    roll: i64 = 0,
    rt: h3_session_pool::H3Runtime = h3_session_pool::h3_runtime_new(0, 1, ""),
    meta: H3SlotMeta[128] = [H3SlotMeta {
    }; 128],
}

var g_h3_clients: H3ClientEntry[8] = [H3ClientEntry {
}; 8];

fn h3_find_client(epoch: i64) -> i64 {
    if epoch <= 0 {
        return -1;
    }
    for i in 0..H3_MAX_CLIENTS {
        if g_h3_clients[i].epoch == epoch {
            return i;
        }
    }
    return -1;
}

fn h3_start_client(epoch: i64, policy: ResolvedUpstreamHttp3, verify_peer: i64, ca_file: const u8[:]) {
    if epoch <= 0 {
        return;
    }
    silly_client_quic_lock();
    if h3_find_client(epoch) >= 0 {
        silly_client_quic_unlock();
        return;
    }
    var free_idx: i64 = -1;
    for i in 0..H3_MAX_CLIENTS {
        if g_h3_clients[i].epoch == 0 {
            free_idx = i;
            break;
        }
    }
    if free_idx >= 0 {
        g_h3_clients[free_idx] = H3ClientEntry {
            epoch: epoch,
            policy: policy,
            verify_peer: verify_peer,
            rt: h3_session_pool::h3_runtime_new(epoch, verify_peer, ca_file),
        };
        if ca_file.len > 0 && ca_file.len <= 512 {
            g_h3_clients[free_idx].ca_file.append(ca_file);
        }
    }
    silly_client_quic_unlock();
}

fn h3_stop_client(epoch: i64) {
    silly_client_quic_lock();
    let idx = h3_find_client(epoch);
    if idx >= 0 {
        h3_session_pool::h3_runtime_free(g_h3_clients[idx].rt);
    }
    silly_client_quic_unlock();
}

fn h3_finish_client(epoch: i64) {
    silly_client_quic_lock();
    let idx = h3_find_client(epoch);
    if idx >= 0 {
        h3_session_pool::h3_runtime_free(g_h3_clients[idx].rt);
        g_h3_clients[idx] = H3ClientEntry {
        };
    }
    silly_client_quic_unlock();
}

fn h3_client_ratio(epoch: i64) -> i64 {
    silly_client_quic_lock();
    let idx = h3_find_client(epoch);
    let r = if idx >= 0 {
        g_h3_clients[idx].policy.ratio
    } else {
        0
    };
    silly_client_quic_unlock();
    return r;
}

fn h3_select_ratio(epoch: i64, is_https: bool, is_unix: bool, proxy_protocol: bool, ratio: i64) -> bool {
    silly_client_quic_lock();
    let idx = h3_find_client(epoch);
    var acc: i64 = if idx >= 0 {
        g_h3_clients[idx].roll
    } else {
        0
    };
    let sel = select_upstream_http3(is_https, is_unix, proxy_protocol, ratio, acc);
    if idx >= 0 {
        g_h3_clients[idx].roll = acc;
    }
    silly_client_quic_unlock();
    return sel;
}

fn h3_stats(epoch: i64) -> UpstreamHttp3Stats {
    silly_client_quic_lock();
    let idx = h3_find_client(epoch);
    var st = UpstreamHttp3Stats {
    };
    if idx >= 0 {
        var live: i64 = 0;
        for s in 0..h3_session_pool::H3_MAX_SESSIONS {
            let st_s = g_h3_clients[idx].rt.table.slots[s].state;
            if st_s != h3_session_pool::H3SessionState.Free && st_s != h3_session_pool::H3SessionState.Dead {
                live += 1;
            }
        }
        st = UpstreamHttp3Stats {
            sessions_live: live,
            sessions_created: g_h3_clients[idx].rt.table.sessions_created,
            streams_multiplexed: g_h3_clients[idx].rt.table.streams_multiplexed,
            h3_requests: g_h3_clients[idx].rt.stats.requests_started,
            fallback_requests: g_h3_clients[idx].rt.stats.fallback_requests,
            session_overflows: g_h3_clients[idx].rt.table.session_overflows,
        };
    }
    silly_client_quic_unlock();
    return st;
}

fn upstream_http3_stats(client: Client) -> UpstreamHttp3StatsResult {
    if client.epoch <= 0 {
        return UpstreamHttp3StatsResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    return UpstreamHttp3StatsResult {
        ok: true,
        stats: h3_stats(client.epoch),
        error: ClientError.None
    };
}

fn h3_slot_index(token: i64) -> i64 {
    return token & (H3_TOKEN_BIT - 1);
}

struct H3SaveMetaAdmission {
    headers: const u8[:] = "",
    admission: NativeSubmitOptions = NativeSubmitOptions {
        ..
    },
    lease: h3_session_pool::H3PoolLease = h3_session_pool::H3PoolLease {
        ..
    },
}

fn h3_save_meta(
    meta: H3SlotMeta&,
    client: Client,
    target_url: const u8[:],
    options: RequestOptions,
    extra: H3SaveMetaAdmission
) {
    meta = H3SlotMeta {
        client: client,
        decoding: options.decoding,
        body_mode: options.body_mode,
        body_length: options.body_length,
        capture_informational: options.capture_informational,
        proxy_protocol: options.proxy_protocol,
        tls_verify: options.tls.verify_peer,
        tls_cache: options.tls.session_cache,
        http2: options.http2,
        http3: options.http3,
        expect: options.expect,
        expect_timeout_ms: options.expect_timeout_ms,
        hops: extra.admission.hops,
        capture_proxy_timing: extra.admission.capture_proxy_timing,
        capture_proxy_bytes: extra.admission.capture_proxy_bytes,
        capture_proxy_tls: extra.admission.capture_proxy_tls,
        pool: extra.admission.pool,
        lease: extra.lease,
    };
    if target_url.len <= 2048 {
        meta.url.append(target_url);
    }
    if options.method.len <= 32 {
        meta.method.append(options.method);
    }
    if extra.headers.len <= 16384 {
        meta.headers_raw.append(extra.headers);
    }
    if options.body.len <= 16384 {
        meta.body_buf.append(options.body);
    }
    if options.tls.ca_file.len <= 512 {
        meta.ca_file.append(options.tls.ca_file);
    }
    if options.correlation.len <= 128 {
        meta.correlation.append(options.correlation);
    }
    if options.proxy_header.len <= 128 {
        meta.proxy_header.append(options.proxy_header);
    }
    if extra.admission.keepalive_timeout_ms > 0 {
        meta.keepalive_ms = extra.admission.keepalive_timeout_ms;
    }
}

fn h3_delegated_request(request: ClientRequest) -> ClientRequest {
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    var native_tok: i64 = 0;
    if idx >= 0 && slot_idx >= 0 && slot_idx < H3_MAX_REQUESTS {
        native_tok = g_h3_clients[idx].rt.reqs[slot_idx].delegated_native_token;
    }
    silly_client_quic_unlock();
    if native_tok == 0 {
        return ClientRequest {
        };
    }
    return ClientRequest {
        pool_owned: request.pool_owned,
        epoch: request.epoch,
        token: native_tok,
        redirect_hops: request.redirect_hops,
        logger: request.logger,
        has_logger: request.has_logger,
        proxy_owned: request.proxy_owned,
    };
}

fn h3_delegate_fallback(idx: i64, slot_idx: i64) -> i64 {
    let m = g_h3_clients[idx].meta[slot_idx];
    let sess_id = g_h3_clients[idx].rt.reqs[slot_idx].session_id;
    let now_ms = silly_transport::monotonic_ms().count;
    if sess_id >= 0 {
        g_h3_clients[idx].rt.table = h3_session_pool::h3_session_release(
            g_h3_clients[idx].rt.table, sess_id, false, 0, now_ms);
        g_h3_clients[idx].rt.reqs[slot_idx].session_id = -1;
    }
    if !m.pool_finished {
        h3_session_pool::h3_pool_finish(g_h3_clients[idx].meta[slot_idx].lease, 1);
        g_h3_clients[idx].meta[slot_idx].pool_finished = true;
    }
    var opts = RequestOptions {
        method: m.method[..],
        headers: EMPTY_PROXY_HEADERS,
        body_mode: m.body_mode,
        body: m.body_buf[..],
        body_length: m.body_length,
        decoding: m.decoding,
        correlation: m.correlation[..],
        capture_informational: m.capture_informational,
        proxy_protocol: m.proxy_protocol,
        proxy_header: m.proxy_header[..],
        tls: UpstreamTlsOptions {
            verify_peer: m.tls_verify,
            ca_file: m.ca_file[..],
            session_cache: m.tls_cache
        },
        http2: m.http2,
        expect: m.expect,
        expect_timeout_ms: m.expect_timeout_ms,
        http3: m.http3,
        ..
    };
    let adm = NativeSubmitOptions {
        hops: m.hops,
        capture_proxy_timing: m.capture_proxy_timing,
        keepalive_timeout_ms: m.keepalive_ms,
        pool: m.pool,
    };
    var url_copy: u8[..2048] = [];
    url_copy.append(m.url[..]);
    var hdrs_copy: u8[..16384] = [];
    hdrs_copy.append(m.headers_raw[..]);
    silly_client_quic_unlock();
    let nat = submit_native(m.client, url_copy[..], opts, hdrs_copy[..], adm);
    silly_client_quic_lock();
    let idx2 = h3_find_client(m.client.epoch);
    if idx2 >= 0 && nat.ok {
        g_h3_clients[idx2].rt.reqs[slot_idx].delegated_native_token = nat.request.token;
    }
    return if nat.ok {
        nat.request.token
    } else {
        -1
    };
}

fn h3_free_slot(idx: i64, slot_idx: i64, ok: bool) {
    let sess_id = g_h3_clients[idx].rt.reqs[slot_idx].session_id;
    let now_ms = silly_transport::monotonic_ms().count;
    if sess_id >= 0 {
        let ka = g_h3_clients[idx].meta[slot_idx].keepalive_ms;
        g_h3_clients[idx].rt.table = h3_session_pool::h3_session_release(
            g_h3_clients[idx].rt.table, sess_id, ok, ka, now_ms);
        if g_h3_clients[idx].rt.table.slots[sess_id].state == h3_session_pool::H3SessionState.Free
            && g_h3_clients[idx].rt.sess_fds[sess_id] >= 0 {
                h3_session_pool::h3_close_session(g_h3_clients[idx].rt, sess_id);
        }
    }
    if !g_h3_clients[idx].meta[slot_idx].pool_finished {
        h3_session_pool::h3_pool_finish(g_h3_clients[idx].meta[slot_idx].lease, if ok {
            0
        } else {
            1
        });
        g_h3_clients[idx].meta[slot_idx].pool_finished = true;
    }
    g_h3_clients[idx].rt.reqs[slot_idx] = h3_session_pool::H3RequestSlot {
    };
    g_h3_clients[idx].meta[slot_idx] = H3SlotMeta {
    };
}

fn h3_clear_slot(epoch: i64, token: i64) {
    silly_client_quic_lock();
    let idx = h3_find_client(epoch);
    let slot_idx = h3_slot_index(token);
    if idx >= 0 && slot_idx >= 0 && slot_idx < H3_MAX_REQUESTS {
        g_h3_clients[idx].rt.reqs[slot_idx] = h3_session_pool::H3RequestSlot {
        };
        g_h3_clients[idx].meta[slot_idx] = H3SlotMeta {
        };
    }
    silly_client_quic_unlock();
}

fn h3_finish_local(request: ClientRequest&) -> ClientOperation {
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx >= 0 && slot_idx >= 0 && slot_idx < H3_MAX_REQUESTS && g_h3_clients[idx].rt.reqs[slot_idx].active {
        let phase = g_h3_clients[idx].rt.reqs[slot_idx].decoder.phase;
        h3_free_slot(idx, slot_idx, phase == h3_session_pool::H3RespPhase.Done);
    }
    silly_client_quic_unlock();
    request = ClientRequest {
    };
    return ClientOperation {
        ok: true,
        error: ClientError.None
    };
}

fn h3_submit_error(error: ClientError) -> ClientSubmitResult {
    return ClientSubmitResult {
        ok: false,
        error: error,
        ..
    };
}

fn trailers_error(error: ClientError) -> ClientTrailers {
    return ClientTrailers {
        ok: false,
        error: error,
        ..
    };
}

fn h3_find_free_request_slot(idx: i64) -> i64 {
    for i in 0..H3_MAX_REQUESTS {
        if !g_h3_clients[idx].rt.reqs[i].active {
            return i;
        }
    }
    return -1;
}

fn h3_snapshot_from_slot(r: h3_session_pool::H3RequestSlot) -> ClientSnapshot {
    let failed = r.decoder.phase == h3_session_pool::H3RespPhase.Failed;
    let done = r.decoder.phase == h3_session_pool::H3RespPhase.Done;
    return ClientSnapshot {
        ok: !failed,
        status: if failed {
            ClientStatus.Failed
        } else if done {
            ClientStatus.Complete
        } else {
            ClientStatus.Active
        },
        error: if failed {
            ClientError.Protocol
        } else {
            ClientError.None
        },
        phase: if done {
            ClientPhase.Complete
        } else if r.headers_ready {
            ClientPhase.Body
        } else {
            ClientPhase.Response
        },
        status_code: r.status as i32,
        received_bytes: r.resp_body.len,
        informational_pending: r.info_pending_count,
        http_version: ClientHttpVersion.Http3,
        ..
    };
}
