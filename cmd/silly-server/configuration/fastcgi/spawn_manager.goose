namespace standalone;

import silly from "../../../..";

import std;

import privilege;

extern fn silly_fcgi_listen_create(owner_uid: u64, owner_gid: u64, chown_owner: i32, dir_out: u8[:],
    sock_out: u8[:]) -> i64;

extern fn silly_fcgi_listen_remove(sock_path: const u8[:], dir_path: const u8[:]) -> i64;

extern fn silly_fcgi_spawn(command: const u8[:], listen_fd: i32, uid: u64, gid: u64, drop_user: i32) -> i64;

extern fn silly_fcgi_signal(pid: i32, force: i32) -> i64;

extern fn silly_fcgi_reap(pid: i32) -> i64;

const FASTCGI_SPAWN_MAX: i64 = 16;
const FASTCGI_SPAWN_SETTLE_MS: i64 = 50;
const FASTCGI_SPAWN_TERM_GRACE_MS: i64 = 500;
const FASTCGI_SPAWN_POLL_MS: i64 = 5;

struct FastCgiSpawnSpec {
    command: const u8[:] = "",
    user: const u8[:] = "",
    uid: u64 = 0,
    gid: u64 = 0,
    drop_user: bool = false,
}

struct FastCgiSpawnProcess {
    pid: i32 = 0,
    alive: bool = false,
    sock_buf: u8[256] = [0; 256],
    sock_len: i64 = 0,
    dir_buf: u8[256] = [0; 256],
    dir_len: i64 = 0,
}

struct FastCgiSpawnManager {
    processes: FastCgiSpawnProcess[FASTCGI_SPAWN_MAX] = [FastCgiSpawnProcess {
        ..
    }; FASTCGI_SPAWN_MAX],
    count: i64 = 0,
}

struct FastCgiErrorBuf {
    buf: u8[256] = [0; 256],
    len: i64 = 0,
}

fn set_spawn_error(err: FastCgiErrorBuf&, msg: const u8[:]) {
    let n = if msg.len < err.buf.len {
        msg.len
    } else {
        err.buf.len
    };
    var i: i64 = 0;
    while i < n {
        err.buf[i] = msg[i];
        i = i + 1;
    }
    err.len = n;
}

fn c_buf_len(buf: const u8[:]) -> i64 {
    var len: i64 = 0;
    while len < buf.len && buf[len] != 0 {
        len = len + 1;
    }
    return len;
}

fn validate_one_spawn_user(spec: FastCgiSpawnSpec, launcher_uid: u64, launcher_gid: u64,
    worker_identity: ServiceIdentity, resolved: FastCgiSpawnSpec&, error_msg: FastCgiErrorBuf&) -> bool {
        resolved = FastCgiSpawnSpec {
            command: spec.command,
            user: spec.user,
            uid: worker_identity.uid,
            gid: worker_identity.gid,
            drop_user: worker_identity.drop,
        };
        if spec.user.len == 0 {
            return true;
        }
        var target: u64[2] = [0; 2];
        let found = silly_transport::silly_unix_user(spec.user, target);
        let lookup = silly_transport::decoded(found);
        if lookup.status != silly_transport::IoStatus.Ready || lookup.count != 1 {
            if lookup.error == silly_transport::silly_unix_account_buffer_error() {
                set_spawn_error(error_msg, "fastcgi spawn user: account lookup buffer limit");
            } else if lookup.error == 0 {
                set_spawn_error(error_msg, "fastcgi spawn user: account not found");
            } else {
                set_spawn_error(error_msg, "fastcgi spawn user: account lookup failed");
            }
            return false;
        }
        if target[0] == 0 {
            set_spawn_error(error_msg, "fastcgi spawn user: privileged user account rejected");
            return false;
        }
        if launcher_uid != 0 && (launcher_uid != target[0] || launcher_gid != target[1]) {
            set_spawn_error(error_msg, "fastcgi spawn user: user account does not match launcher");
            return false;
        }
        resolved.uid = target[0];
        resolved.gid = target[1];
        resolved.drop_user = launcher_uid == 0;
        return true;
    }

fn fastcgi_validate_spawn_users(specs: FastCgiSpawnSpec[:], launcher_uid: u64, launcher_gid: u64,
    worker_identity: ServiceIdentity, resolved_specs: FastCgiSpawnSpec[:], error_msg: FastCgiErrorBuf&) -> bool {
        if specs.len > resolved_specs.len {
            set_spawn_error(error_msg, "fastcgi spawn: resolved specs buffer too small");
            return false;
        }
        var i: i64 = 0;
        while i < specs.len {
            var resolved = FastCgiSpawnSpec {
                ..
            };
            if !validate_one_spawn_user(specs[i], launcher_uid, launcher_gid, worker_identity, resolved, error_msg) {
                return false;
            }
            resolved_specs[i] = resolved;
            i = i + 1;
        }
        return true;
    }

fn any_spawn_alive(manager: FastCgiSpawnManager&) -> bool {
    var i: i64 = 0;
    while i < manager.count {
        if manager.processes[i].alive {
            return true;
        }
        i = i + 1;
    }
    return false;
}

fn reap_spawn_pass(manager: FastCgiSpawnManager&) {
    var i: i64 = 0;
    while i < manager.count {
        if manager.processes[i].alive {
            let rc = silly_fcgi_reap(manager.processes[i].pid);
            if rc != 0 {
                manager.processes[i].alive = false;
            }
        }
        i = i + 1;
    }
}

fn fastcgi_spawn_stop_all(manager: FastCgiSpawnManager&) {
    if manager.count == 0 {
        return;
    }
    var i: i64 = 0;
    while i < manager.count {
        if manager.processes[i].alive && manager.processes[i].pid > 0 {
            silly_fcgi_signal(manager.processes[i].pid, 0);
        }
        i = i + 1;
    }
    var waited: i64 = 0;
    while waited < FASTCGI_SPAWN_TERM_GRACE_MS && any_spawn_alive(manager) {
        reap_spawn_pass(manager);
        if !any_spawn_alive(manager) {
            break;
        }
        sleep_ms(FASTCGI_SPAWN_POLL_MS);
        waited = waited + FASTCGI_SPAWN_POLL_MS;
    }
    if any_spawn_alive(manager) {
        i = 0;
        while i < manager.count {
            if manager.processes[i].alive && manager.processes[i].pid > 0 {
                silly_fcgi_signal(manager.processes[i].pid, 1);
            }
            i = i + 1;
        }
        while any_spawn_alive(manager) {
            reap_spawn_pass(manager);
            if any_spawn_alive(manager) {
                sleep_ms(1);
            }
        }
    }
    i = 0;
    while i < manager.count {
        let slen = manager.processes[i].sock_len;
        let dlen = manager.processes[i].dir_len;
        if slen > 0 || dlen > 0 {
            silly_fcgi_listen_remove(manager.processes[i].sock_buf[..slen], manager.processes[i].dir_buf[..dlen]);
        }
        manager.processes[i] = FastCgiSpawnProcess {
            ..
        };
        i = i + 1;
    }
    manager.count = 0;
}

fn settle_spawn_liveness(manager: FastCgiSpawnManager&, error_msg: FastCgiErrorBuf&) -> bool {
    var elapsed: i64 = 0;
    while elapsed < FASTCGI_SPAWN_SETTLE_MS {
        sleep_ms(FASTCGI_SPAWN_POLL_MS);
        elapsed = elapsed + FASTCGI_SPAWN_POLL_MS;
        var i: i64 = 0;
        while i < manager.count {
            if manager.processes[i].alive {
                let rc = silly_fcgi_reap(manager.processes[i].pid);
                if rc != 0 {
                    manager.processes[i].alive = false;
                    set_spawn_error(error_msg, "fastcgi spawn failed: child exited during startup");
                    return false;
                }
            }
            i = i + 1;
        }
    }
    return true;
}

fn fastcgi_spawn_start_all(manager: FastCgiSpawnManager&, specs: FastCgiSpawnSpec[:],
    worker_identity: ServiceIdentity, error_msg: FastCgiErrorBuf&) -> bool {
        if specs.len > FASTCGI_SPAWN_MAX {
            set_spawn_error(error_msg, "fastcgi spawn: slot capacity exceeded");
            return false;
        }
        manager.count = 0;
        var i: i64 = 0;
        while i < specs.len {
            let spec = specs[i];
            let chown_owner: i32 = if spec.drop_user {
                1
            } else {
                0
            };
            manager.processes[i] = FastCgiSpawnProcess {
                ..
            };
            let fd = silly_fcgi_listen_create(spec.uid, spec.gid, chown_owner,
                manager.processes[i].dir_buf[..], manager.processes[i].sock_buf[..]);
            if fd < 0 {
                set_spawn_error(error_msg, "fastcgi spawn failed: socket create error");
                fastcgi_spawn_stop_all(manager);
                return false;
            }
            manager.processes[i].dir_len = c_buf_len(manager.processes[i].dir_buf[..]);
            manager.processes[i].sock_len = c_buf_len(manager.processes[i].sock_buf[..]);
            manager.count = i + 1;
            let pid = silly_fcgi_spawn(spec.command, fd as i32, spec.uid, spec.gid, chown_owner);
            if pid <= 0 {
                set_spawn_error(error_msg, "fastcgi spawn failed: process launch error");
                fastcgi_spawn_stop_all(manager);
                return false;
            }
            manager.processes[i].pid = pid as i32;
            manager.processes[i].alive = true;
            i = i + 1;
        }
        if !settle_spawn_liveness(manager, error_msg) {
            fastcgi_spawn_stop_all(manager);
            return false;
        }
        return true;
    }
