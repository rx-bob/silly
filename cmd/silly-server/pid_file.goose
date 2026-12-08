namespace standalone;

import std;

extern fn silly_pid_parent(path: const u8[:]) -> i64;

extern fn silly_pid_open(dir: i32, name: const u8[:], create: i32) -> i64;

extern fn silly_pid_stage_collision(error: i64) -> i64;

extern fn silly_pid_lock(fd: i32) -> i64;

extern fn silly_pid_stat(fd: i32, result: u64[:]) -> i64;

extern fn silly_pid_path_stat(dir: i32, name: const u8[:], result: u64[:]) -> i64;

extern fn silly_pid_current() -> i64;

extern fn silly_pid_uid() -> i64;

extern fn silly_pid_write(fd: i32, bytes: const u8[:]) -> i64;

extern fn silly_pid_read(fd: i32, bytes: u8[:]) -> i64;

extern fn silly_pid_dead(pid: i64) -> i64;

extern fn silly_pid_publish(dir: i32, stage: const u8[:], target: const u8[:], replace: i32) -> i64;

extern fn silly_pid_unlink(dir: i32, name: const u8[:]) -> i64;

extern fn silly_pid_close(fd: i32) -> i64;

struct PidLease {
    dir: i32 = -1,
    inode: i32 = -1,
    name: u8[..4096] = [],
    stage: u8[..64] = [],
    published: bool = false,
    pid: i64 = 0,
    device: u64 = 0,
    serial: u64 = 0,
    identity_known: bool = false,
}

fn pid_identity_matches(left: u64[:], right: u64[:]) -> bool {
    return left[0] == right[0] && left[1] == right[1];
}

fn pid_text_value(bytes: const u8[:]) -> i64 {
    if bytes.len < 2 || bytes.len > 11 || bytes[bytes.len - 1] != '\n' {
        return 0;
    }
    var pid: i64 = 0;
    for byte in bytes[..bytes.len - 1] {
        if byte < '0' || byte > '9' {
            return 0;
        }
        pid = pid * 10 + (byte - '0');
        if pid > 2147483647 {
            return 0;
        }
    }
    return pid;
}

fn pid_read<Read>(fd: i32) -> i64 {
    var buffer: u8[12] = [0; 12];
    let count = Read(fd, buffer);
    if count < 0 || count >= buffer.len {
        return 0;
    }
    return pid_text_value(buffer[..count]);
}

fn pid_remove_matching<Stat, PathStat, Read, Unlink>(lease: PidLease&, name: const u8[:], check_pid: bool) -> bool {
    var owned: u64[5] = [0; 5];
    var entry: u64[5] = [0; 5];
    if Stat(lease.inode, owned) != 0 {
        return false;
    }
    if lease.identity_known && (owned[0] != lease.device || owned[1] != lease.serial) {
        return false;
    }
    let found = PathStat(lease.dir, name, entry);
    if found == -1 {
        return true;
    }
    if found != 0 {
        return false;
    }
    if !pid_identity_matches(owned, entry) {
        return true;
    }
    if check_pid {
        var bytes: u8[12] = [0; 12];
        let count = Read(lease.inode, bytes);
        if count < 0 {
            return false;
        }
        if count >= bytes.len || bytes[..count] != str(lease.pid, "\n") {
            return true;
        }
    }
    return Unlink(lease.dir, name) == 0;
}

fn retire_pid_with<Stat, PathStat, Read, Unlink, Close>(lease: PidLease&) -> bool {
    var ok = true;
    if lease.inode >= 0 {
        if lease.published {
            ok = pid_remove_matching(lease, lease.name, true, Stat, PathStat, Read, Unlink);
        } else if lease.stage.len > 0 {
            ok = pid_remove_matching(lease, lease.stage, false, Stat, PathStat, Read, Unlink);
        }
        let closed = Close(lease.inode) == 0;
        ok = ok && closed;
        lease.inode = -1;
    }
    if lease.dir >= 0 {
        let closed = Close(lease.dir) == 0;
        ok = ok && closed;
        lease.dir = -1;
    }
    lease.published = false;
    lease.identity_known = false;
    return ok;
}

fn pid_replace_stale<Open, Stat, PathStat, Uid, Lock, Dead, Read, Publish, Close>(lease: PidLease&) -> i64 {
    var before: u64[5] = [0; 5];
    let found = PathStat(lease.dir, lease.name, before);
    if found != 0 || before[4] != 1 || before[3] != 1 || before[2] != Uid()as u64 {
        return 1;
    }
    let opened = Open(lease.dir, lease.name, 0);
    if opened < 0 {
        return -opened;
    }
    let old = opened as i32;
    var info: u64[5] = [0; 5];
    var entry: u64[5] = [0; 5];
    var error = Stat(old, info);
    if error == 0 {
        if !pid_identity_matches(before, info) || info[4] != 1 || info[3] != 1 || info[2] != Uid()as u64 {
            error = 1;
        } else {
            error = Lock(old);
        }
    }
    if error == 0 {
        error = PathStat(lease.dir, lease.name, entry);
    }
    if error == 0 {
        if !pid_identity_matches(info, entry) || entry[3] != 1 || entry[4] != 1 || entry[2] != Uid()as u64
            || Dead(pid_read(old, Read)) != 1 {
            error = 1;
        } else {
            error = Publish(lease.dir, lease.stage, lease.name, 1);
            if error == 0 {
                lease.published = true;
            }
        }
    }
    let closed = Close(old);
    return if error != 0 {
        error
    } else {
        closed
    };
}

fn stage_pid<Open, Collision, Stat, Uid, Lock, Write>(lease: PidLease&) -> i64 {
    // A stale private stage is not overwritten; try bounded fresh names.
    for attempt in 64 {
        lease.stage.clear();
        lease.stage.append(str(".silly-pid-", lease.pid, "-", attempt));
        if lease.stage == lease.name {
            continue;
        }
        let fd = Open(lease.dir, lease.stage, 1);
        if fd >= 0 {
            lease.inode = fd as i32;
            break;
        }
        if Collision(fd) == 0 {
            return -fd;
        }
    }
    if lease.inode < 0 {
        return 1;
    }
    var identity: u64[5] = [0; 5];
    let inspected = Stat(lease.inode, identity);
    if inspected != 0 {
        return inspected;
    }
    lease.device = identity[0];
    lease.serial = identity[1];
    lease.identity_known = true;
    if identity[2] != Uid()as u64 || identity[3] != 1 || identity[4] != 1 {
        return 1;
    }
    let locked = Lock(lease.inode);
    if locked != 0 {
        return locked;
    }
    let written = Write(lease.inode, str(lease.pid, "\n"));
    if written != 0 {
        return written;
    }
    return 0;
}

fn acquire_pid_with<Parent, Current, Open, Collision, Lock, Write, Publish, Stat, PathStat, Uid, Dead, Read, Close>(
    lease: PidLease&, path: const u8[:]) -> i64 {
    if path.len == 0 {
        return 0;
    }
    var split: i64 = -1;
    for i in path.len {
        if path[i] == '/' {
            split = i;
        }
    }
    lease.name.append(path[split + 1..]);
    if lease.name.len == 0 || lease.name == "." || lease.name == ".." {
        return 22;
    }
    let parent = if split < 0 {
        "."
    } else {
        path[..split + 1]
    };
    let dir = Parent(parent);
    if dir < 0 {
        return -dir;
    }
    lease.dir = dir as i32;
    lease.pid = Current();
    let staged = stage_pid(lease, Open, Collision, Stat, Uid, Lock, Write);
    if staged != 0 {
        return staged;
    }
    let published = Publish(lease.dir, lease.stage, lease.name, 0);
    if published == 0 {
        lease.published = true;
        return 0;
    }
    if published == -1 {
        return pid_replace_stale(lease, Open, Stat, PathStat, Uid, Lock, Dead, Read, Publish, Close);
    }
    return published;
}

fn acquire_pid(lease: PidLease&, path: const u8[:]) -> i64 {
    return acquire_pid_with(lease, path, silly_pid_parent, silly_pid_current, silly_pid_open, silly_pid_stage_collision,
        silly_pid_lock, silly_pid_write, silly_pid_publish, silly_pid_stat, silly_pid_path_stat,
        silly_pid_uid, silly_pid_dead, silly_pid_read, silly_pid_close);
}

fn retire_pid(lease: PidLease&) -> bool {
    return retire_pid_with(lease, silly_pid_stat, silly_pid_path_stat, silly_pid_read,
        silly_pid_unlink, silly_pid_close);
}

struct PidLifecycleResult {
    error: i64 = 0,
    served: bool = false,
    retired: bool = false,
}

fn pid_lifecycle<Acquire, Serve, Retire>(lease: PidLease&, pending: bool) -> PidLifecycleResult {
    if pending {
        return PidLifecycleResult {
            served: true,
            retired: true,
            ..
        };
    }
    let error = Acquire(lease);
    let served = error == 0 && Serve();
    let retired = Retire(lease);
    return PidLifecycleResult {
        error: error,
        served: served,
        retired: retired,
    };
}
