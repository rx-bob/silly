namespace silly;

import src.fastcgi.client.fastcgi_types;
import src.fastcgi.wire.fastcgi_wire_types;
import src.transport.transport;

fn fcgi_close_fd(pool: FastCgiPool&, fd: i32) {
    if fd < 0 {
        return;
    }
    var desc = silly_transport::Descriptor {
        fd: fd
    };
    let _ = silly_transport::close(desc);
    pool.closed_count += 1;
}

fn fcgi_remove_slot(pool: FastCgiPool&, idx: i64) {
    let last = pool.slots.len - 1;
    var i = idx;
    while i < last {
        pool.slots[i] = pool.slots[i + 1];
        i += 1;
    }
    let _ = pool.slots.pop();
}

fn fcgi_probe_idle_fd(fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    var fds: i32[1] = [fd];
    var interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let res = silly_transport::poll(fds, interests, events, 0);
    if res.status != silly_transport::IoStatus.Ready {
        return false;
    }
    let ev = events[0];
    let bad = silly_transport::READ | silly_transport::CLOSED | silly_transport::ERROR;
    return (ev & bad) == 0;
}

fn fastcgi_pool_evict_expired(pool: FastCgiPool&, now: i64, keepalive_ms: i64) {
    if keepalive_ms <= 0 {
        fastcgi_pool_close_all(pool);
        return;
    }
    var i: i64 = 0;
    while i < pool.slots.len {
        let slot = pool.slots[i];
        if !slot.active || (now - slot.idle_since_ms) >= keepalive_ms {
            fcgi_close_fd(pool, slot.fd);
            fcgi_remove_slot(pool, i);
        } else {
            i += 1;
        }
    }
}

fn fastcgi_pool_acquire(
    pool: FastCgiPool&,
    endpoint_id: i32,
    now: i64,
    keepalive_ms: i64,
) -> i32 {
    fastcgi_pool_evict_expired(pool, now, keepalive_ms);
    if keepalive_ms <= 0 {
        return -1;
    }
    var i = pool.slots.len - 1;
    while i >= 0 {
        let slot = pool.slots[i];
        if slot.active && slot.endpoint_id == endpoint_id {
            let fd = slot.fd;
            fcgi_remove_slot(pool, i);
            if fcgi_probe_idle_fd(fd) {
                pool.reused_count += 1;
                return fd;
            }
            fcgi_close_fd(pool, fd);
        }
        i -= 1;
    }
    return -1;
}

fn fastcgi_pool_release(
    pool: FastCgiPool&,
    endpoint_id: i32,
    fd: i32,
    now: i64,
    keepalive_ms: i64,
) {
    if fd < 0 {
        return;
    }
    if keepalive_ms <= 0 {
        fcgi_close_fd(pool, fd);
        return;
    }
    fastcgi_pool_evict_expired(pool, now, keepalive_ms);
    if pool.slots.len >= FCGI_POOL_CAP {
        let oldest = pool.slots[0];
        fcgi_close_fd(pool, oldest.fd);
        fcgi_remove_slot(pool, 0);
    }
    pool.slots.push(FastCgiIdleSlot {
        active: true,
        endpoint_id: endpoint_id,
        fd: fd,
        idle_since_ms: now,
    });
}

fn fastcgi_pool_close_all(pool: FastCgiPool&) {
    for i in 0..pool.slots.len {
        fcgi_close_fd(pool, pool.slots[i].fd);
    }
    pool.slots.clear();
}

fn fcgi_close_state_fd(state: FastCgiTransfer&, pool: FastCgiPool&) {
    if state.fd >= 0 {
        fcgi_close_fd(pool, state.fd);
        state.fd = -1;
    }
}

fn fcgi_release_or_close(state: FastCgiTransfer&, pool: FastCgiPool&, now: i64) {
    let can_pool = state.keep_conn_requested
        && state.keepalive_timeout_ms > 0
        && state.end_request_seen
        && state.stdin_eof_sent
        && state.tx_off >= state.tx_buf.len
        && state.protocol_status == FCGI_REQUEST_COMPLETE
        && !state.early_stopped
        && !state.cl_mismatch
        && !state.failed;
    if can_pool {
        fastcgi_pool_release(pool, state.endpoint_id, state.fd, now, state.keepalive_timeout_ms);
        state.fd = -1;
    } else {
        fcgi_close_state_fd(state, pool);
    }
}
