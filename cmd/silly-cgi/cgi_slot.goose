namespace standalone;

import silly from "../..";

const CGI_MAX_SLOTS: i64 = 64;

enum CgiSlotPhase {
    Free,
    ReadingRequest,
    WaitingWorker,
    Running,
    FlushingEnd,
    Terminating,
    KeepAliveIdle,
}

struct CgiSlot {
    phase: CgiSlotPhase = CgiSlotPhase.Free,
    fcgi_fd: i32 = -1,
    child_pid: i32 = -1,
    stdin_fd: i32 = -1,
    stdout_fd: i32 = -1,
    stderr_fd: i32 = -1,
    stdin_eof_sent: bool = false,
    stdout_eof: bool = false,
    stderr_eof: bool = false,
    child_reaped: bool = false,
    exit_status: i32 = 0,
    term_sent: bool = false,
    kill_sent: bool = false,
    term_deadline_ms: i64 = 0,
    idle_seq: i64 = 0,
    wait_seq: i64 = 0,
    dec: silly::FcgiServerDecoder = silly::FcgiServerDecoder {
    },
    head: CgiHeaderDetector = CgiHeaderDetector {
    },
    tx_buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [],
    tx_off: i64 = 0,
    stdin_off: i64 = 0,
    close_after_flush: bool = false,
}

struct CgiPool {
    max_workers: i64 = CGI_DEFAULT_MAX_WORKERS,
    active_workers: i64 = 0,
    open_conns: i64 = 0,
    draining: bool = false,
    socket_owned: bool = false,
    next_seq: i64 = 1,
    slots: CgiSlot[..CGI_MAX_SLOTS] = [],
}

fn cgi_pool_init(pool: CgiPool&, max_workers: i64, socket_owned: bool) {
    pool.max_workers = max_workers;
    pool.active_workers = 0;
    pool.open_conns = 0;
    pool.draining = false;
    pool.socket_owned = socket_owned;
    pool.next_seq = 1;
    pool.slots.clear();
    var i: i64 = 0;
    while i < CGI_MAX_SLOTS {
        pool.slots.push(CgiSlot {
        });
        i += 1;
    }
}

fn cgi_pool_accept_paused(pool: const CgiPool&) -> bool {
    return pool.draining || pool.active_workers >= pool.max_workers || pool.open_conns >= CGI_MAX_SLOTS;
}

fn cgi_pool_has_terminating(pool: const CgiPool&) -> bool {
    for i in 0..pool.slots.len {
        if pool.slots[i].phase == CgiSlotPhase.Terminating {
            return true;
        }
    }
    return false;
}

fn cgi_slot_reset_request(slot: CgiSlot&) {
    slot.child_pid = -1;
    slot.stdin_fd = -1;
    slot.stdout_fd = -1;
    slot.stderr_fd = -1;
    slot.stdin_eof_sent = false;
    slot.stdout_eof = false;
    slot.stderr_eof = false;
    slot.child_reaped = false;
    slot.exit_status = 0;
    slot.term_sent = false;
    slot.kill_sent = false;
    slot.term_deadline_ms = 0;
    slot.wait_seq = 0;
    slot.dec = silly::FcgiServerDecoder {
    };
    slot.head.head_buf.clear();
    slot.head.headers_complete = false;
    slot.head.overflowed = false;
    slot.tx_buf.clear();
    slot.tx_off = 0;
    slot.stdin_off = 0;
    slot.close_after_flush = false;
}

fn cgi_slot_reset_for_keepalive(slot: CgiSlot&, pool: CgiPool&) {
    cgi_slot_reset_request(slot);
    slot.phase = CgiSlotPhase.KeepAliveIdle;
    slot.idle_seq = pool.next_seq;
    pool.next_seq += 1;
}

fn cgi_close_fd(fd: i32&) {
    if fd >= 0 {
        var d = silly_transport::Descriptor {
            fd: fd,
        };
        silly_transport::close(d);
        fd = -1;
    }
}

fn cgi_slot_free(slot: CgiSlot&, pool: CgiPool&) {
    if slot.fcgi_fd >= 0 {
        cgi_close_fd(slot.fcgi_fd);
        if pool.open_conns > 0 {
            pool.open_conns -= 1;
        }
    }
    cgi_slot_reset_request(slot);
    slot.idle_seq = 0;
    slot.phase = CgiSlotPhase.Free;
}

fn cgi_pool_find_oldest_idle(pool: const CgiPool&) -> i64 {
    var best_idx: i64 = -1;
    var best_seq: i64 = 0;
    for i in 0..pool.slots.len {
        if pool.slots[i].phase == CgiSlotPhase.KeepAliveIdle {
            if best_idx < 0 || pool.slots[i].idle_seq < best_seq {
                best_idx = i;
                best_seq = pool.slots[i].idle_seq;
            }
        }
    }
    return best_idx;
}

fn cgi_pool_alloc_slot(pool: CgiPool&) -> i64 {
    for i in 0..pool.slots.len {
        if pool.slots[i].phase == CgiSlotPhase.Free {
            return i;
        }
    }
    let evict_idx = cgi_pool_find_oldest_idle(pool);
    if evict_idx >= 0 {
        cgi_slot_free(pool.slots[evict_idx], pool);
        return evict_idx;
    }
    return -1;
}

fn cgi_pool_next_waiter(pool: const CgiPool&) -> i64 {
    var best_idx: i64 = -1;
    var best_seq: i64 = 0;
    for i in 0..pool.slots.len {
        if pool.slots[i].phase == CgiSlotPhase.WaitingWorker {
            if best_idx < 0 || pool.slots[i].wait_seq < best_seq {
                best_idx = i;
                best_seq = pool.slots[i].wait_seq;
            }
        }
    }
    return best_idx;
}

struct CgiPollSet {
    pfds: i32[256] = [-1; 256],
    pints: i32[256] = [0; 256],
    pevs: i32[256] = [0; 256],
    slot_fcgi_idx: i64[CGI_MAX_SLOTS] = [-1; CGI_MAX_SLOTS],
    slot_in_idx: i64[CGI_MAX_SLOTS] = [-1; CGI_MAX_SLOTS],
    slot_out_idx: i64[CGI_MAX_SLOTS] = [-1; CGI_MAX_SLOTS],
    slot_err_idx: i64[CGI_MAX_SLOTS] = [-1; CGI_MAX_SLOTS],
    n: i64 = 0,
    accept_idx: i64 = -1,
}

fn cgi_add_poll_fd(
    pfds: i32[:],
    pints: i32[:],
    pevs: i32[:],
    n: i64&,
    fd: i32,
    mask: i32,
) -> i64 {
    let idx = n;
    pfds[idx] = fd;
    pints[idx] = mask;
    pevs[idx] = 0;
    n += 1;
    return idx;
}

fn cgi_build_poll_set(ps: CgiPollSet&, pool: const CgiPool&, listen_fd: i32, wake_fd: i32) {
    ps.n = 0;
    if wake_fd >= 0 {
        cgi_add_poll_fd(ps.pfds[..], ps.pints[..], ps.pevs[..], ps.n, wake_fd, 1);
    }
    ps.accept_idx = if !cgi_pool_accept_paused(pool) && listen_fd >= 0 {
        cgi_add_poll_fd(ps.pfds[..], ps.pints[..], ps.pevs[..], ps.n, listen_fd, 1)
    } else {
        -1
    };
    for i in 0..pool.slots.len {
        ps.slot_fcgi_idx[i] = -1;
        ps.slot_in_idx[i] = -1;
        ps.slot_out_idx[i] = -1;
        ps.slot_err_idx[i] = -1;
        let ph = pool.slots[i].phase;
        if ph == CgiSlotPhase.Free || ph == CgiSlotPhase.Terminating {
            continue;
        }
        if pool.slots[i].fcgi_fd >= 0 {
            var mask: i32 = 1;
            if pool.slots[i].tx_off < pool.slots[i].tx_buf.len {
                mask = mask + 2;
            }
            ps.slot_fcgi_idx[i] = cgi_add_poll_fd(
                ps.pfds[..], ps.pints[..], ps.pevs[..], ps.n, pool.slots[i].fcgi_fd, mask);
        }
        if ph == CgiSlotPhase.Running {
            if pool.slots[i].stdin_fd >= 0 && pool.slots[i].stdin_off < pool.slots[i].dec.stdin_buf.len {
                ps.slot_in_idx[i] = cgi_add_poll_fd(
                    ps.pfds[..], ps.pints[..], ps.pevs[..], ps.n, pool.slots[i].stdin_fd, 2);
            }
            if pool.slots[i].stdout_fd >= 0 {
                ps.slot_out_idx[i] = cgi_add_poll_fd(
                    ps.pfds[..], ps.pints[..], ps.pevs[..], ps.n, pool.slots[i].stdout_fd, 1);
            }
            if pool.slots[i].stderr_fd >= 0 {
                ps.slot_err_idx[i] = cgi_add_poll_fd(
                    ps.pfds[..], ps.pints[..], ps.pevs[..], ps.n, pool.slots[i].stderr_fd, 1);
            }
        }
    }
}
