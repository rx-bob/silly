namespace standalone;

import silly from "../..";

import os;
import std;

const CGI_POLL_READ: i32 = 1;
const CGI_POLL_WRITE: i32 = 2;
const CGI_POLL_ERR: i32 = 4;
const CGI_TERM_GRACE_MS: i64 = 150;
const CGI_SHUTDOWN_GRACE_MS: i64 = 100;

fn cgi_log_verbose(verbose: bool, msg: const u8[:]) {
    if verbose {
        write_stderr(msg);
    }
}

fn cgi_close_child_pipes(slot: CgiSlot&) {
    cgi_close_fd(slot.stdin_fd);
    cgi_close_fd(slot.stdout_fd);
    cgi_close_fd(slot.stderr_fd);
}

fn cgi_begin_terminate(slot: CgiSlot&, now_ms: i64) {
    cgi_close_child_pipes(slot);
    if slot.child_pid > 0 && !slot.child_reaped {
        if !slot.term_sent {
            cgi_signal(slot.child_pid, 0);
            slot.term_sent = true;
            slot.term_deadline_ms = now_ms + CGI_TERM_GRACE_MS;
        }
        slot.phase = CgiSlotPhase.Terminating;
    } else {
        slot.phase = CgiSlotPhase.Terminating;
    }
}

fn cgi_step_terminating(slot: CgiSlot&, pool: CgiPool&, now_ms: i64) {
    if slot.child_pid > 0 && !slot.child_reaped {
        var st: i32[2] = [0, 0];
        let rc = cgi_reap(slot.child_pid, st[..]);
        if rc == 1 || rc == 2 || rc < 0 {
            slot.child_reaped = true;
            if pool.active_workers > 0 {
                pool.active_workers -= 1;
            }
        } else if now_ms >= slot.term_deadline_ms && !slot.kill_sent {
            cgi_signal(slot.child_pid, 1);
            slot.kill_sent = true;
        }
    }
    if slot.child_pid <= 0 || slot.child_reaped {
        cgi_slot_free(slot, pool);
    }
}

fn cgi_queue_error(slot: CgiSlot&, status_code: i32) {
    slot.tx_buf.clear();
    slot.tx_off = 0;
    cgi_write_error_response(slot.tx_buf, slot.dec.request_id, status_code);
    slot.close_after_flush = !slot.dec.keep_conn;
    slot.phase = CgiSlotPhase.FlushingEnd;
}

fn cgi_spawn_slot(slot: CgiSlot&, pool: CgiPool&, pass_authz: bool, verbose: bool) {
    let env = cgi_env_build(slot.dec.params_buf[0..slot.dec.params_buf.len], pass_authz);
    if env.overflow {
        cgi_log_verbose(verbose, "silly-cgi: env build overflow\n");
        cgi_queue_error(slot, 500);
        return;
    }
    if env.script_filename.len == 0 {
        cgi_log_verbose(verbose, "silly-cgi: missing SCRIPT_FILENAME\n");
        cgi_queue_error(slot, 404);
        return;
    }
    let st = cgi_stat_script(env.script_filename[0..env.script_filename.len]);
    if st != 0 {
        let code: i32 = if st == 1 {
            404
        } else if st == 2 {
            403
        } else {
            500
        };
        cgi_queue_error(slot, code);
        return;
    }
    var fds: i32[3] = [-1, -1, -1];
    let pid = cgi_spawn(
        env.script_filename[0..env.script_filename.len],
        env.cwd[0..env.cwd.len],
        env.env_packed[0..env.env_packed.len],
        fds[..],
    );
    if pid <= 0 {
        cgi_log_verbose(verbose, "silly-cgi: spawn failed\n");
        cgi_queue_error(slot, 500);
        return;
    }
    slot.child_pid = pid as i32;
    slot.stdin_fd = fds[0];
    slot.stdout_fd = fds[1];
    slot.stderr_fd = fds[2];
    pool.active_workers += 1;
    slot.phase = CgiSlotPhase.Running;
    if slot.dec.stdin_eof && slot.dec.stdin_buf.len == 0 && slot.stdin_fd >= 0 {
        cgi_close_fd(slot.stdin_fd);
        slot.stdin_eof_sent = true;
    }
}

fn cgi_promote_waiters(pool: CgiPool&, pass_authz: bool, verbose: bool) {
    while !pool.draining && pool.active_workers < pool.max_workers {
        let idx = cgi_pool_next_waiter(pool);
        if idx < 0 {
            break;
        }
        cgi_spawn_slot(pool.slots[idx], pool, pass_authz, verbose);
    }
}

fn cgi_handle_fcgi_read(slot: CgiSlot&, pool: CgiPool&, pass_authz: bool, verbose: bool, now_ms: i64) {
    var buf: u8[16384] = [0; 16384];
    let fdesc = silly_transport::Descriptor {
        fd: slot.fcgi_fd,
    };
    let res = silly_transport::read(fdesc, buf[..]);
    if res.status == silly_transport::IoStatus.WouldBlock || res.status == silly_transport::IoStatus.Interrupted {
        return;
    }
    if res.status != silly_transport::IoStatus.Ready || res.count == 0 {
        if slot.phase == CgiSlotPhase.Running {
            cgi_begin_terminate(slot, now_ms);
        } else {
            cgi_slot_free(slot, pool);
        }
        return;
    }
    if slot.phase == CgiSlotPhase.KeepAliveIdle {
        slot.phase = CgiSlotPhase.ReadingRequest;
    }
    if !silly::fcgi_srv_feed(slot.dec, buf[0..res.count]) {
        if slot.phase == CgiSlotPhase.Running {
            cgi_begin_terminate(slot, now_ms);
        } else {
            cgi_slot_free(slot, pool);
        }
        return;
    }
    if slot.dec.aborted {
        if slot.phase == CgiSlotPhase.Running {
            cgi_begin_terminate(slot, now_ms);
        } else {
            cgi_slot_free(slot, pool);
        }
        return;
    }
    if slot.dec.begin_seen && slot.dec.role != silly::FCGI_RESPONDER {
        slot.tx_buf.clear();
        slot.tx_off = 0;
        silly::fcgi_write_end_request(slot.tx_buf, slot.dec.request_id, 0, silly::FCGI_UNKNOWN_ROLE);
        slot.close_after_flush = true;
        slot.phase = CgiSlotPhase.FlushingEnd;
        return;
    }
    if slot.phase == CgiSlotPhase.ReadingRequest && slot.dec.params_eof {
        if pool.active_workers < pool.max_workers && !pool.draining {
            cgi_spawn_slot(slot, pool, pass_authz, verbose);
        } else {
            slot.phase = CgiSlotPhase.WaitingWorker;
            slot.wait_seq = pool.next_seq;
            pool.next_seq += 1;
        }
    }
}

fn cgi_handle_fcgi_write(slot: CgiSlot&, pool: CgiPool&) {
    if slot.tx_off >= slot.tx_buf.len {
        slot.tx_buf.clear();
        slot.tx_off = 0;
        if slot.phase == CgiSlotPhase.FlushingEnd {
            if slot.close_after_flush || !slot.dec.keep_conn {
                cgi_slot_free(slot, pool);
            } else {
                cgi_slot_reset_for_keepalive(slot, pool);
            }
        }
        return;
    }
    let fdesc = silly_transport::Descriptor {
        fd: slot.fcgi_fd,
    };
    var empty_body: u8[0] = [];
    let res = silly_transport::write_parts(fdesc, slot.tx_buf[slot.tx_off..slot.tx_buf.len], empty_body[..]);
    if res.status == silly_transport::IoStatus.WouldBlock || res.status == silly_transport::IoStatus.Interrupted {
        return;
    }
    if res.status != silly_transport::IoStatus.Ready {
        cgi_slot_free(slot, pool);
        return;
    }
    slot.tx_off += res.count;
    if slot.tx_off >= slot.tx_buf.len {
        slot.tx_buf.clear();
        slot.tx_off = 0;
        if slot.phase == CgiSlotPhase.FlushingEnd {
            if slot.close_after_flush || !slot.dec.keep_conn {
                cgi_slot_free(slot, pool);
            } else {
                cgi_slot_reset_for_keepalive(slot, pool);
            }
        }
    }
}

fn cgi_finish_child(slot: CgiSlot&, pool: CgiPool&) {
    if !slot.child_reaped && slot.child_pid > 0 {
        var st: i32[2] = [0, 0];
        let rc = cgi_reap(slot.child_pid, st[..]);
        if rc == 1 || rc == 2 {
            slot.child_reaped = true;
            slot.exit_status = if rc == 1 {
                st[1]
            } else {
                128 + st[1]
            };
            if pool.active_workers > 0 {
                pool.active_workers -= 1;
            }
        } else if rc < 0 {
            slot.child_reaped = true;
            slot.exit_status = 1;
            if pool.active_workers > 0 {
                pool.active_workers -= 1;
            }
        } else {
            return;
        }
    }
    if !slot.head.headers_complete && slot.exit_status != 0 {
        cgi_queue_error(slot, 502);
        return;
    }
    if !slot.head.headers_complete && slot.head.head_buf.len > 0 {
        silly::fcgi_write_stdout_record(slot.tx_buf, slot.dec.request_id, slot.head.head_buf[..]);
    }
    let empty: const u8[:] = "";
    silly::fcgi_write_stdout_record(slot.tx_buf, slot.dec.request_id, empty);
    silly::fcgi_write_end_request(slot.tx_buf, slot.dec.request_id, slot.exit_status, silly::FCGI_REQUEST_COMPLETE);
    slot.close_after_flush = !slot.dec.keep_conn;
    slot.phase = CgiSlotPhase.FlushingEnd;
}

fn cgi_handle_child_pipes(slot: CgiSlot&, pool: CgiPool&, verbose: bool, now_ms: i64) {
    if slot.stdin_fd >= 0 {
        if slot.stdin_off < slot.dec.stdin_buf.len {
            let w = cgi_pipe_write(slot.stdin_fd, slot.dec.stdin_buf[slot.stdin_off..slot.dec.stdin_buf.len]);
            if w > 0 {
                slot.stdin_off += w;
            } else if w == -2 {
                cgi_close_fd(slot.stdin_fd);
            }
        }
        if slot.stdin_fd >= 0 && slot.dec.stdin_eof && slot.stdin_off >= slot.dec.stdin_buf.len {
            cgi_close_fd(slot.stdin_fd);
            slot.stdin_eof_sent = true;
        }
    }
    if slot.stdout_fd >= 0 {
        var out_buf: u8[16384] = [0; 16384];
        let r = cgi_pipe_read(slot.stdout_fd, out_buf[..]);
        if r > 0 {
            let chunk = out_buf[0..r];
            if !slot.head.headers_complete {
                let was_complete = slot.head.headers_complete;
                if !cgi_head_feed(slot.head, chunk) {
                    cgi_begin_terminate(slot, now_ms);
                    return;
                }
                if slot.head.headers_complete && !was_complete {
                    silly::fcgi_write_stdout_record(slot.tx_buf, slot.dec.request_id, slot.head.head_buf[..]);
                }
            } else {
                silly::fcgi_write_stdout_record(slot.tx_buf, slot.dec.request_id, chunk);
            }
        } else if r == 0 || r == -2 {
            cgi_close_fd(slot.stdout_fd);
            slot.stdout_eof = true;
        }
    }
    if slot.stderr_fd >= 0 {
        var err_buf: u8[4096] = [0; 4096];
        let r = cgi_pipe_read(slot.stderr_fd, err_buf[..]);
        if r > 0 {
            let chunk = err_buf[0..r];
            cgi_log_verbose(verbose, chunk);
            silly::fcgi_write_stderr_record(slot.tx_buf, slot.dec.request_id, chunk);
        } else if r == 0 || r == -2 {
            cgi_close_fd(slot.stderr_fd);
            slot.stderr_eof = true;
        }
    }
    if slot.stdout_eof && slot.stderr_eof {
        cgi_finish_child(slot, pool);
    }
}

fn cgi_shutdown_drain(pool: CgiPool&, verbose: bool) {
    pool.draining = true;
    let start = silly_transport::monotonic_ms();
    let deadline = start.count + CGI_SHUTDOWN_GRACE_MS;
    for i in 0..pool.slots.len {
        let ph = pool.slots[i].phase;
        if ph == CgiSlotPhase.Running || ph == CgiSlotPhase.Terminating {
            cgi_begin_terminate(pool.slots[i], start.count);
        } else if ph != CgiSlotPhase.Free {
            cgi_slot_free(pool.slots[i], pool);
        }
    }
    while pool.active_workers > 0 {
        let now = silly_transport::monotonic_ms();
        for i in 0..pool.slots.len {
            if pool.slots[i].phase == CgiSlotPhase.Terminating {
                if now.count >= deadline && !pool.slots[i].kill_sent && pool.slots[i].child_pid > 0 {
                    cgi_signal(pool.slots[i].child_pid, 1);
                    pool.slots[i].kill_sent = true;
                }
                cgi_step_terminating(pool.slots[i], pool, now.count);
            }
        }
        if pool.active_workers > 0 {
            var pfds: i32[1] = [-1];
            var pints: i32[1] = [0];
            var pevs: i32[1] = [0];
            silly_transport::poll(pfds[..0], pints[..0], pevs[..0], 5);
        }
    }
    cgi_log_verbose(verbose, "silly-cgi: shutdown complete\n");
}

fn cgi_accept_one(listen_fd: i32, pool: CgiPool&) {
    let ldesc = silly_transport::Descriptor {
        fd: listen_fd,
    };
    let cfd = silly_transport::accept(ldesc);
    if cfd.status == silly_transport::IoStatus.Ready && cfd.descriptor.fd >= 0 {
        let sidx = cgi_pool_alloc_slot(pool);
        if sidx >= 0 {
            pool.slots[sidx].fcgi_fd = cfd.descriptor.fd;
            pool.slots[sidx].phase = CgiSlotPhase.ReadingRequest;
            pool.open_conns += 1;
        } else {
            var cdesc = cfd.descriptor;
            silly_transport::close(cdesc);
        }
    }
}

fn cgi_dispatch_slot(
    slot: CgiSlot&,
    pool: CgiPool&,
    ev_fcgi: i32,
    ev_pipes: i32,
    cfg_flags: i32,
    now_ms: i64,
) {
    let pass_authz = (cfg_flags & 1) != 0;
    let verbose = (cfg_flags & 2) != 0;
    if (ev_fcgi & (CGI_POLL_READ + CGI_POLL_ERR)) != 0 {
        cgi_handle_fcgi_read(slot, pool, pass_authz, verbose, now_ms);
    }
    if slot.phase == CgiSlotPhase.Running {
        if ev_pipes != 0 {
            cgi_handle_child_pipes(slot, pool, verbose, now_ms);
        } else if slot.stdout_eof && slot.stderr_eof {
            cgi_finish_child(slot, pool);
        }
    }
    if slot.phase != CgiSlotPhase.Free && (ev_fcgi & CGI_POLL_WRITE) != 0 {
        cgi_handle_fcgi_write(slot, pool);
    }
}

fn cgi_dispatch_all(ps: const CgiPollSet&, pool: CgiPool&, cfg_flags: i32, now_ms: i64) {
    for i in 0..pool.slots.len {
        let ph = pool.slots[i].phase;
        if ph == CgiSlotPhase.Free {
            continue;
        }
        if ph == CgiSlotPhase.Terminating {
            cgi_step_terminating(pool.slots[i], pool, now_ms);
            continue;
        }
        let fidx = ps.slot_fcgi_idx[i];
        let iidx = ps.slot_in_idx[i];
        let oidx = ps.slot_out_idx[i];
        let eidx = ps.slot_err_idx[i];
        let ev_fcgi: i32 = if fidx >= 0 {
            ps.pevs[fidx]
        } else {
            0
        };
        let ev_pipes: i32 = (if iidx >= 0 {
            ps.pevs[iidx]
        } else {
            0
        })
            + (if oidx >= 0 {
                ps.pevs[oidx]
            } else {
                0
            })
            + (if eidx >= 0 {
                ps.pevs[eidx]
            } else {
                0
            });
        cgi_dispatch_slot(pool.slots[i], pool, ev_fcgi, ev_pipes, cfg_flags, now_ms);
    }
}

fn cgi_run_loop(listen_fd: i32, wake_fd: i32, pool: CgiPool&, pass_authz: bool, verbose: bool) {
    var ps = CgiPollSet {
    };
    var sig_flags: i32[2] = [0, 0];
    let cfg_flags: i32 = (if pass_authz {
        1
    } else {
        0
    }) + (if verbose {
        2
    } else {
        0
    });

    while !pool.draining {
        cgi_signal_state(sig_flags[..]);
        if sig_flags[0] != 0 {
            break;
        }
        cgi_build_poll_set(ps, pool, listen_fd, wake_fd);
        let timeout: i32 = if cgi_pool_has_terminating(pool) {
            10
        } else {
            500
        };
        let pr = silly_transport::poll(ps.pfds[0..ps.n], ps.pints[0..ps.n], ps.pevs[0..ps.n], timeout);
        if pr.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        let now = silly_transport::monotonic_ms();
        if ps.accept_idx >= 0 && (ps.pevs[ps.accept_idx] & CGI_POLL_READ) != 0 {
            cgi_accept_one(listen_fd, pool);
        }
        cgi_dispatch_all(ps, pool, cfg_flags, now.count);
        cgi_promote_waiters(pool, pass_authz, verbose);
    }
    cgi_shutdown_drain(pool, verbose);
}
