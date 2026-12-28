namespace silly;

import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite_types;
import src.request.forms.request;
import src.routing.redirect.redirect_types;
import src.routing.types.route_types;
import src.server.core.server_options;

const DEFAULT_MAX_DELEGATIONS: i64 = 5;
const MAX_DELEGATIONS_CAP: i64 = 64;
const REPROXY_URL_BYTES_MAX: i64 = 4096;
const REPROXY_TARGET_BYTES_MAX: i64 = 8192;
const REPROXY_COOKIES_MAX: i64 = 16;
const REPROXY_COOKIE_BYTES_MAX: i64 = 4096;
const REPROXY_REPLAY_BODY_MAX: i64 = 16384;
const REPROXY_POOL_MAX: i64 = 32;
const REPROXY_REMOTE_ROUTE_ID: i64 = -2;

const ROUTE_REPROXY_ENABLED_BIT: i64 = 288230376151711744;
const ROUTE_REMOTE_REPROXY_HANDLER_BIT: i64 = 144115188075855872;
const ROUTE_MAX_DELEGATIONS_SET_BIT: i64 = 140737488355328;
const ROUTE_MAX_DELEGATIONS_SHIFT: i64 = 39;
const ROUTE_MAX_DELEGATIONS_MASK: i64 = 255;

struct ReproxyOptions {
    enabled: bool = true,
}

struct ReproxyH2Context {
    owner_slot: i64 = -1,
    stream_id: i64 = -1,
    options: ServerOptions = ServerOptions {
    },
}

struct ReproxyHopInput {
    options: ServerOptions = ServerOptions {
    },
    url: const u8[:] = "",
    orig_status: i32 = 200,
}

struct ReproxyBufferedState {
    local_slot: ReproxySlot = ReproxySlot {
    },
    pool_idx: i64 = -1,
    cur_scope: i64 = 0,
    cur_leaf: i64 = -1,
    cur_remote: bool = false,
    did_reproxy: bool = false,
}

enum ReproxyTargetKind {
    None,
    Internal,
    Remote,
    Invalid,
}

struct ReproxyTargetInput {
    url: const u8[:] = "",
    orig_scope: i64 = 0,
    orig_status: i32 = 200,
    orig_method: const u8[:] = "",
    orig_host: HostContext = HostContext {
    },
    is_tls: bool = false,
}

struct ReproxyStreamTargetInput {
    url: const u8[:] = "",
    cur_scope: i64 = 0,
    orig_status: i32 = 200,
    orig_method: const u8[:] = "",
    listener_id: i64 = 0,
    is_tls: bool = false,
    orig_authority: const u8[:] = "",
}

struct ReproxyTarget {
    kind: ReproxyTargetKind = ReproxyTargetKind.None,
    route_id: i64 = -1,
    raw_suffix_start: i64 = -1,
    host_selection: HostSelection = HostSelection {
    },
    leaf: i64 = -1,
    is_https: bool = false,
    preserve_body: bool = false,
    target_buf: u8[REPROXY_TARGET_BYTES_MAX] = [0; REPROXY_TARGET_BYTES_MAX],
    target_len: i64 = 0,
    host_buf: u8[256] = [0; 256],
    host_len: i64 = 0,
    method_buf: u8[32] = [0; 32],
    method_len: i64 = 0,
}

enum ReproxyStreamAction {
    PassThrough,
    Redispatch,
    Handled,
}

const EMPTY_REPROXY_COOKIE_FIELD: HeaderField = HeaderField {
    name_start: 0,
    name_bytes: 0,
    value_start: 0,
    value_bytes: 0,
};

struct ReproxySlot {
    active: bool = false,
    owner_slot: i64 = -1,
    stream_id: i64 = -1,
    delegations: i64 = 0,
    is_remote: bool = false,
    is_https: bool = false,
    preserve_body: bool = false,
    pending_dispatch: bool = false,
    orig_client_method_buf: u8[32] = [0; 32],
    orig_client_method_len: i64 = 0,
    fetch_method_buf: u8[32] = [0; 32],
    fetch_method_len: i64 = 0,
    target_buf: u8[REPROXY_TARGET_BYTES_MAX] = [0; REPROXY_TARGET_BYTES_MAX],
    target_len: i64 = 0,
    target_host_buf: u8[256] = [0; 256],
    target_host_len: i64 = 0,
    target_route_id: i64 = -1,
    target_raw_suffix_start: i64 = -1,
    target_host_selection: HostSelection = HostSelection {
    },
    target_leaf: i64 = -1,
    cookie_fields: HeaderField[REPROXY_COOKIES_MAX] = [EMPTY_REPROXY_COOKIE_FIELD; REPROXY_COOKIES_MAX],
    cookie_count: i64 = 0,
    cookie_bytes: u8[REPROXY_COOKIE_BYTES_MAX] = [0; REPROXY_COOKIE_BYTES_MAX],
    cookie_bytes_len: i64 = 0,
    replay_body: u8[REPROXY_REPLAY_BODY_MAX] = [0; REPROXY_REPLAY_BODY_MAX],
    replay_body_len: i64 = 0,
    replay_body_overflow: bool = false,
}

fn valid_max_delegations(limit: i64) -> bool {
    return limit >= 0 && limit <= MAX_DELEGATIONS_CAP;
}

fn plan_reproxy_enabled<R>(plan: RoutePlan<R>) -> bool {
    return (plan.status_modules & ROUTE_REPROXY_ENABLED_BIT) != 0;
}

fn plan_remote_reproxy_enabled<R>(plan: RoutePlan<R>) -> bool {
    return (plan.status_modules & ROUTE_REMOTE_REPROXY_HANDLER_BIT) != 0;
}

fn plan_max_delegations<R>(plan: RoutePlan<R>) -> i64 {
    if (plan.status_modules & ROUTE_MAX_DELEGATIONS_SET_BIT) == 0 {
        return DEFAULT_MAX_DELEGATIONS;
    }
    return (plan.status_modules >> ROUTE_MAX_DELEGATIONS_SHIFT) & ROUTE_MAX_DELEGATIONS_MASK;
}

fn encode_max_delegations(status_modules: i64, limit: i64) -> i64 {
    let cleared = status_modules & ~(ROUTE_MAX_DELEGATIONS_MASK << ROUTE_MAX_DELEGATIONS_SHIFT);
    return cleared | ROUTE_MAX_DELEGATIONS_SET_BIT
        | ((limit & ROUTE_MAX_DELEGATIONS_MASK) << ROUTE_MAX_DELEGATIONS_SHIFT);
}

fn is_reproxy_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.Reproxy;
}

fn is_remote_reproxy_request(request: Request) -> bool {
    return request.route_id == REPROXY_REMOTE_ROUTE_ID;
}

fn valid_reproxy_url(url: const u8[:]) -> bool {
    if url.len == 0 || url.len > REPROXY_URL_BYTES_MAX {
        return false;
    }
    let parsed = parse_redirect_url(url);
    if !parsed.valid {
        return false;
    }
    if parsed.has_path_wildcard {
        return false;
    }
    if parsed.absolute && parsed.host_kind != RedirectHostKind.Exact {
        return false;
    }
    return true;
}

fn reproxy_pool_acquire(pool: ReproxySlot[:], active_count: i64&, owner_slot: i64,
    stream_id: i64) -> i64 {
        for index in pool.len {
            if !pool[index].active {
                pool[index] = ReproxySlot {
                    active: true,
                    owner_slot: owner_slot,
                    stream_id: stream_id,
                };
                active_count += 1;
                return index;
            }
        }
        return -1;
    }

fn reproxy_pool_find(pool: ReproxySlot[:], owner_slot: i64, stream_id: i64) -> i64 {
    for index in pool.len {
        if pool[index].active && pool[index].owner_slot == owner_slot
            && pool[index].stream_id == stream_id {
                return index;
        }
    }
    return -1;
}

fn reproxy_pool_release(pool: ReproxySlot[:], active_count: i64&, owner_slot: i64,
    stream_id: i64) {
        for index in pool.len {
            if pool[index].active && pool[index].owner_slot == owner_slot
                && pool[index].stream_id == stream_id {
                    pool[index].active = false;
                    pool[index].owner_slot = -1;
                    pool[index].stream_id = -1;
                    pool[index].pending_dispatch = false;
                    if active_count > 0 {
                        active_count -= 1;
                    }
            }
        }
    }
