namespace silly_client;

import .http3_policy;
import .request;
import .response;
import .transport;
import .types;

const H3_TOKEN_BIT: i64 = 1 << 60;
const H3_MAX_REQUESTS: i64 = 128;

struct H3Slot {
    active: bool = false,
    delegated_native_token: i64 = 0,
    status: i64 = 0,
    headers_ready: bool = false,
}

struct H3ClientEntry {
    epoch: i64 = 0,
    policy: ResolvedUpstreamHttp3 = ResolvedUpstreamHttp3 {
    },
    roll: i64 = 0,
    engine: i64 = 0,
    sessions_opened: i64 = 0,
    requests_started: i64 = 0,
    fallback_requests: i64 = 0,
    ecn_ce_events: i64 = 0,
    reqs: H3Slot[128] = [H3Slot {
    }; 128],
}

var g_h3_clients: H3ClientEntry[..] = [];

fn h3_find_client(epoch: i64) -> i64 {
    if epoch <= 0 || g_h3_clients.len == 0 {
        return -1;
    }
    for i in 0..g_h3_clients.len {
        if g_h3_clients[i].epoch == epoch {
            return i;
        }
    }
    return -1;
}

fn h3_start_client(epoch: i64, policy: ResolvedUpstreamHttp3, verify_peer: i64, ca_file: const u8[:]) {
    if epoch <= 0 || policy.ratio <= 0 {
        return;
    }
    if h3_find_client(epoch) >= 0 {
        return;
    }
    g_h3_clients.push(H3ClientEntry {
        epoch: epoch,
        policy: policy,
        roll: 0,
        engine: silly_client_quic_engine_new(verify_peer, ca_file, 64),
        ..
    });
}

fn h3_stop_client(epoch: i64) {
    let idx = h3_find_client(epoch);
    if idx < 0 {
        return;
    }
    if g_h3_clients[idx].engine > 0 {
        silly_client_quic_engine_free(g_h3_clients[idx].engine);
        g_h3_clients[idx].engine = 0;
    }
}

fn h3_finish_client(epoch: i64) {
    let idx = h3_find_client(epoch);
    if idx < 0 {
        return;
    }
    h3_stop_client(epoch);
    let last = g_h3_clients.len - 1;
    if idx != last {
        g_h3_clients[idx] = g_h3_clients[last];
    }
    g_h3_clients.pop();
}

fn h3_client_ratio(epoch: i64) -> i64 {
    let idx = h3_find_client(epoch);
    if idx < 0 {
        return 0;
    }
    return g_h3_clients[idx].policy.ratio;
}

fn h3_next_roll(epoch: i64) -> i64 {
    let idx = h3_find_client(epoch);
    if idx < 0 {
        return 0;
    }
    let r = g_h3_clients[idx].roll;
    g_h3_clients[idx].roll = (r + 1) % 100;
    return r;
}

fn h3_stats(epoch: i64) -> UpstreamHttp3Stats {
    let idx = h3_find_client(epoch);
    if idx < 0 {
        return UpstreamHttp3Stats {
        };
    }
    return UpstreamHttp3Stats {
        sessions_created: g_h3_clients[idx].sessions_opened,
        h3_requests: g_h3_clients[idx].requests_started,
        ..
    };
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
        error: ClientError.None,
    };
}

fn h3_submit(client: Client, url: u8[:], options: RequestOptions, headers: u8[:],
    admission: NativeSubmitOptions) -> ClientSubmitResult {
        let idx = h3_find_client(client.epoch);
        if idx < 0 {
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        var slot_idx: i64 = -1;
        for i in 0..H3_MAX_REQUESTS {
            if !g_h3_clients[idx].reqs[i].active {
                slot_idx = i;
                break;
            }
        }
        if slot_idx < 0 {
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Limit,
                ..
            };
        }
        g_h3_clients[idx].reqs[slot_idx] = H3Slot {
            active: true,
            ..
        };
        g_h3_clients[idx].requests_started += 1;
        return ClientSubmitResult {
            ok: true,
            request: ClientRequest {
                epoch: client.epoch,
                token: slot_idx | H3_TOKEN_BIT,
                ..
            },
            error: ClientError.None,
        };
    }

fn h3_slot_index(token: i64) -> i64 {
    return token & (H3_TOKEN_BIT - 1);
}

fn h3_delegated_request(request: ClientRequest) -> ClientRequest {
    let idx = h3_find_client(request.epoch);
    if idx < 0 {
        return ClientRequest {
        };
    }
    let slot_idx = h3_slot_index(request.token);
    if slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS {
        return ClientRequest {
        };
    }
    let native_tok = g_h3_clients[idx].reqs[slot_idx].delegated_native_token;
    if native_tok == 0 {
        return ClientRequest {
        };
    }
    return ClientRequest {
        pool_owned: request.pool_owned,
        epoch: request.epoch,
        token: native_tok,
        ..
    };
}

recursive fn h3_snapshot(request: ClientRequest, capture_timing: bool) -> ClientSnapshot {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        var fields: i64[17] = [0; 17];
        return snapshot_result(delegated, fields, silly_client_poll(delegated.epoch, delegated.token, fields));
    }
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS {
        return ClientSnapshot {
            error: ClientError.Invalid,
            ..
        };
    }
    return ClientSnapshot {
        error: ClientError.None,
        ..
    };
}

recursive fn h3_read(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_read_result(silly_client_read(delegated.epoch, delegated.token, output));
    }
    return ClientReadResult {
        ok: true,
        count: 0,
        error: ClientError.None,
    };
}

recursive fn h3_headers(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_read_result(silly_client_headers(delegated.epoch, delegated.token, output));
    }
    return ClientReadResult {
        ok: true,
        count: 0,
        error: ClientError.None,
    };
}

recursive fn h3_response(request: ClientRequest) -> ClientResponse {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return response(delegated);
    }
    return ClientResponse {
        error: ClientError.None,
        ..
    };
}

recursive fn h3_trailers(request: ClientRequest) -> ClientTrailers {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return trailers(delegated);
    }
    return ClientTrailers {
        error: ClientError.None,
        ..
    };
}

recursive fn h3_take_informational(request: ClientRequest) -> ClientResponse {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return take_informational(delegated);
    }
    return ClientResponse {
        error: ClientError.None,
        ..
    };
}

recursive fn h3_write_upload(request: ClientRequest, bytes: u8[:]) -> ClientReadResult {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_read_result(silly_client_upload(delegated.epoch, delegated.token, bytes));
    }
    return ClientReadResult {
        ok: true,
        count: bytes.len,
        error: ClientError.None,
    };
}

recursive fn h3_finish_upload(request: ClientRequest) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_operation(silly_client_upload_end(delegated.epoch, delegated.token));
    }
    return ClientOperation {
        ok: true,
        error: ClientError.None,
    };
}

recursive fn h3_cancel(request: ClientRequest) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_operation(silly_client_cancel(delegated.epoch, delegated.token));
    }
    return ClientOperation {
        ok: true,
        error: ClientError.None,
    };
}

recursive fn h3_release(request: ClientRequest&) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        let res = client_operation(silly_client_release(delegated.epoch, delegated.token));
        if res.ok {
            request = ClientRequest {
            };
        }
        return res;
    }
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx >= 0 && slot_idx >= 0 && slot_idx < H3_MAX_REQUESTS {
        g_h3_clients[idx].reqs[slot_idx].active = false;
    }
    request = ClientRequest {
    };
    return ClientOperation {
        ok: true,
        error: ClientError.None,
    };
}

recursive fn h3_abandon(request: ClientRequest&) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        let res = client_operation(silly_client_abandon(delegated.epoch, delegated.token));
        if res.ok || res.error == ClientError.Stale {
            request = ClientRequest {
            };
        }
        return res;
    }
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx >= 0 && slot_idx >= 0 && slot_idx < H3_MAX_REQUESTS {
        g_h3_clients[idx].reqs[slot_idx].active = false;
    }
    request = ClientRequest {
    };
    return ClientOperation {
        ok: true,
        error: ClientError.None,
    };
}
