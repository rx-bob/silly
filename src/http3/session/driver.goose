namespace http3;

import src.http3.session.connection;
import src.http3.session.drain;
import src.http3.session.options;
import src.http3.session.streams;

const H3_EV_CONN_OPEN: i64 = 1;
const H3_EV_STREAM_DATA: i64 = 2;
const H3_EV_STREAM_FIN: i64 = 3;
const H3_EV_STREAM_RESET: i64 = 4;
const H3_EV_STOP_SENDING: i64 = 5;
const H3_EV_CONN_CLOSE: i64 = 6;

root struct H3OwnerStorage {
    initialized: bool = false,
    config: Http3ListenerConfig = Http3ListenerConfig {
    },
    udp_fd: i32 = -1,
    drain_hook_handle: i64 = 0,
    drains: H3DrainState[>..] = [],
    last_activity_ms: i64[>..] = [],
    next_expiry_ms: i64 = -1,
}

fn h3_owner_init(owner: H3OwnerStorage&, cfg: Http3ListenerConfig, udp_fd: i32, now_ms: i64) {
    if !cfg.enabled {
        owner.initialized = false;
        owner.udp_fd = -1;
        owner.next_expiry_ms = -1;
        return;
    }
    owner.initialized = true;
    owner.config = cfg;
    owner.udp_fd = udp_fd;
    owner.next_expiry_ms = if cfg.idle_timeout_ms > 0 {
        now_ms + cfg.idle_timeout_ms
    } else {
        -1
    };
}

fn h3_driver_reset_stream(session: H3ConnectionSession&, key: H3StreamKey) -> bool {
    if !h3_stream_current(session.streams, key) {
        return false;
    }
    let slot .= session.streams.slots[key.slot];
    if slot.completed {
        return false;
    }
    slot.completed = true;
    return h3_stream_close(session.streams, session.conn, key);
}

fn h3_driver_recompute_expiry(owner: H3OwnerStorage&) {
    if !owner.initialized || owner.config.idle_timeout_ms <= 0 {
        owner.next_expiry_ms = -1;
        return;
    }
    var earliest: i64 = -1;
    for i in owner.last_activity_ms.len {
        let exp = owner.last_activity_ms[i] + owner.config.idle_timeout_ms;
        if earliest < 0 || exp < earliest {
            earliest = exp;
        }
    }
    owner.next_expiry_ms = earliest;
}

fn h3_driver_on_activity(owner: H3OwnerStorage&, conn_idx: i64, now_ms: i64) {
    if !owner.initialized || conn_idx < 0 || conn_idx >= owner.last_activity_ms.len {
        return;
    }
    owner.last_activity_ms[conn_idx] = now_ms;
    h3_driver_recompute_expiry(owner);
}

fn h3_driver_check_idle(owner: H3OwnerStorage&, conn_idx: i64, now_ms: i64) -> bool {
    if !owner.initialized || owner.config.idle_timeout_ms <= 0 {
        return false;
    }
    if conn_idx < 0 || conn_idx >= owner.last_activity_ms.len {
        return false;
    }
    return (now_ms - owner.last_activity_ms[conn_idx]) >= owner.config.idle_timeout_ms;
}

fn h3_driver_next_poll_timeout_ms(owner: H3OwnerStorage&, base_timeout_ms: i32, now_ms: i64) -> i32 {
    if !owner.initialized || owner.next_expiry_ms < 0 {
        return base_timeout_ms;
    }
    let remaining = owner.next_expiry_ms - now_ms;
    if remaining <= 0 {
        return 0;
    }
    if base_timeout_ms < 0 || remaining < base_timeout_ms {
        return remaining as i32;
    }
    return base_timeout_ms;
}

fn h3_driver_dispatch_event(owner: H3OwnerStorage&, ev_type: i64, conn_idx: i64,
    stream_id: i64, now_ms: i64) -> bool {
        if !owner.initialized {
            return false;
        }
        if ev_type == H3_EV_CONN_OPEN
            || ev_type == H3_EV_STREAM_DATA
            || ev_type == H3_EV_STREAM_FIN {
                h3_driver_on_activity(owner, conn_idx, now_ms);
                return true;
        }
        if ev_type == H3_EV_STREAM_RESET
            || ev_type == H3_EV_STOP_SENDING {
                h3_driver_on_activity(owner, conn_idx, now_ms);
                return stream_id >= 0;
        }
        if ev_type == H3_EV_CONN_CLOSE {
            if conn_idx >= 0 && conn_idx < owner.drains.len {
                owner.drains[conn_idx].closed = true;
            }
            return true;
        }
        return false;
    }

fn h3_driver_dispatch_stream_event(owner: H3OwnerStorage&, session: H3ConnectionSession&,
    key: H3StreamKey, ev_type: i64, conn_idx: i64, now_ms: i64) -> bool {
        if !owner.initialized {
            return false;
        }
        if ev_type == H3_EV_STREAM_RESET || ev_type == H3_EV_STOP_SENDING {
            h3_driver_on_activity(owner, conn_idx, now_ms);
            return h3_driver_reset_stream(session, key);
        }
        return h3_driver_dispatch_event(owner, ev_type, conn_idx, key.stream_id, now_ms);
    }

fn h3_driver_loop_tick(owner: H3OwnerStorage&, options_http3_config: i64, draining: bool, now_ms: i64) {
    if options_http3_config == 0 {
        return;
    }
    if !owner.initialized {
        var cfg = default_http3_listener_config();
        cfg.enabled = true;
        cfg.provider = options_http3_config;
        h3_owner_init(owner, cfg, -1, now_ms);
    }
    if owner.udp_fd >= 0 && owner.drain_hook_handle != 0 {
        h3_driver_on_activity(owner, 0, now_ms);
    }
    if draining {
        for i in owner.drains.len {
            let drain .= owner.drains[i];
            if !drain.goaway_sent {
                drain.goaway_sent = true;
                drain.draining = true;
                drain.drain_started_ms = now_ms;
                drain.graceful_timeout_ms = if owner.config.graceful_shutdown_timeout_ms > 0 {
                    owner.config.graceful_shutdown_timeout_ms
                } else {
                    5000
                };
                if drain.goaway_cutoff_id < 0 {
                    drain.goaway_cutoff_id = 0;
                }
            }
            let timed_out = drain.drain_started_ms >= 0
                && (now_ms - drain.drain_started_ms) >= drain.graceful_timeout_ms;
            if timed_out {
                drain.closed = true;
                drain.close_error_code = H3_ERR_NO_ERROR;
            }
        }
    }
}
