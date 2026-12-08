namespace pid_subject;

import cli from "../../../../cmd/silly-server";

import std;

import cli.pid_file;
import cli.privilege_gate;

struct Case {
    name: const u8[:] = "",
    check: bool = false,
    verified: bool = true,
    pending: bool = false,
    foreign: bool = false,
    dead: bool = false,
    failure: i64 = 0,
    displacement: i64 = -1,
    change_content: bool = false,
    post_failure: bool = false,
}

struct System {
    entry: i64 = 0,
    stage: bool = false,
    acquired: i64 = 0,
    opened: bool[3] = [false; 3],
    closed: i64 = 0,
    removed: i64 = 0,
    eligible: bool = false,
    content_matches: bool = true,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:],
    lease: standalone::PidLease&, system: System, terminal: bool) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"eligible\":", system.eligible,
        ",\"published\":", if lease.published {
            1
        } else {
            0
        }, ",\"entry\":", system.entry,
        ",\"acquired\":", system.acquired, ",\"closed\":", system.closed,
        ",\"removed\":", system.removed, ",\"terminal\":", terminal, "}}\n");
}

fn fill(info: u64[:], inode: i64) {
    info[0] = 10;
    info[1] = inode as u64;
    info[2] = 100;
    info[3] = 1;
    info[4] = 1;
}

fn mock_parent(spec: Case, system: System&, path: const u8[:]) -> i64 {
    assert(path == "run/");
    if spec.failure == 1 {
        return -13;
    }
    system.acquired += 1;
    system.opened[0] = true;
    return 10;
}

fn mock_current() -> i64 {
    return 123;
}

fn mock_uid() -> i64 {
    return 100;
}

fn mock_open(spec: Case, system: System&, dir: i32, name: const u8[:], create: i32) -> i64 {
    assert(dir == 10);
    if create != 0 {
        if spec.failure == 2 {
            return -13;
        }
        system.stage = true;
        system.acquired += 1;
        system.opened[1] = true;
        return 11;
    }
    assert(name == "worker.pid");
    assert(system.entry == 2);
    system.acquired += 1;
    system.opened[2] = true;
    return 12;
}

fn mock_collision(error: i64) -> i64 {
    return if error == -17 {
        1
    } else {
        0
    };
}

fn mock_lock(spec: Case, fd: i32) -> i64 {
    return if spec.failure == 3 || (fd == 12 && spec.failure == 6) {
        5
    } else {
        0
    };
}

fn mock_write(spec: Case, fd: i32, bytes: const u8[:]) -> i64 {
    assert(fd == 11);
    assert(bytes == "123\n");
    return if spec.failure == 4 {
        5
    } else {
        0
    };
}

fn mock_publish(spec: Case, system: System&, dir: i32, stage: const u8[:], target: const u8[:], replace: i32) -> i64 {
    assert(dir == 10);
    assert(stage != target);
    assert(system.stage);
    assert(target == "worker.pid");
    if spec.failure == 5 {
        return 5;
    }
    if replace == 0 && system.entry != 0 {
        return -1;
    }
    assert(replace == 0 || (system.entry == 2 && spec.dead));
    system.stage = false;
    system.entry = 1;
    return 0;
}

fn mock_stat(fd: i32, info: u64[:]) -> i64 {
    fill(info, if fd == 11 {
            1
        } else {
            2
        });
    return 0;
}

fn mock_path_stat(system: System&, dir: i32, name: const u8[:], info: u64[:]) -> i64 {
    assert(dir == 10);
    let inode = if name == "worker.pid" {
        system.entry
    } else if system.stage {
        1
    } else {
        0
    };
    if inode == 0 {
        return -1;
    }
    fill(info, inode);
    return 0;
}

fn mock_read(system: System&, fd: i32, bytes: u8[:]) -> i64 {
    let text = if fd == 12 {
        "122\n"
    } else if system.content_matches {
        "123\n"
    } else {
        "124\n"
    };
    for i in text.len {
        bytes[i] = text[i];
    }
    return text.len;
}

fn mock_dead(spec: Case, pid: i64) -> i64 {
    assert(pid == 122);
    return if spec.dead {
        1
    } else {
        0
    };
}

fn mock_close(system: System&, fd: i32) -> i64 {
    assert(fd >= 10);
    assert(fd <= 12);
    assert(system.opened[fd - 10]);
    system.opened[fd - 10] = false;
    system.closed += 1;
    return 0;
}

fn mock_unlink(system: System&, dir: i32, name: const u8[:]) -> i64 {
    assert(dir == 10);
    if name == "worker.pid" {
        system.removed = system.entry;
        system.entry = 0;
    } else {
        assert(system.stage);
        system.stage = false;
    }
    return 0;
}

fn trace(data: u8[>..]&, spec: Case) {
    var lease = standalone::PidLease {
    };
    var system = System {
    };
    row(data, "init", "[]", lease, system, false);
    if spec.foreign {
        system.entry = 2;
    }

    fn parent(path: const u8[:]) -> i64 {
        return mock_parent(spec, system, path);
    }

    fn open(dir: i32, name: const u8[:], create: i32) -> i64 {
        return mock_open(spec, system, dir, name, create);
    }

    fn lock(fd: i32) -> i64 {
        return mock_lock(spec, fd);
    }

    fn write(fd: i32, bytes: const u8[:]) -> i64 {
        return mock_write(spec, fd, bytes);
    }

    fn publish(dir: i32, stage: const u8[:], target: const u8[:], replace: i32) -> i64 {
        return mock_publish(spec, system, dir, stage, target, replace);
    }

    fn dead(pid: i64) -> i64 {
        return mock_dead(spec, pid);
    }
    trace_shared(data, spec, system, lease, parent, open, lock, write, publish, dead);
}

fn trace_shared<Parent, Open, Lock, Write, Publish, Dead>(
    data: u8[>..]&, spec: Case, system: System&, lease: standalone::PidLease&) {
    fn path_stat(dir: i32, name: const u8[:], info: u64[:]) -> i64 {
        return mock_path_stat(system, dir, name, info);
    }

    fn read(fd: i32, bytes: u8[:]) -> i64 {
        return mock_read(system, fd, bytes);
    }

    fn close(fd: i32) -> i64 {
        return mock_close(system, fd);
    }

    fn unlink(dir: i32, name: const u8[:]) -> i64 {
        return mock_unlink(system, dir, name);
    }

    fn claim(lease: standalone::PidLease&) -> i64 {
        return standalone::acquire_pid_with(lease, "run/worker.pid", Parent, mock_current, Open, mock_collision,
            Lock, Write, Publish, mock_stat, path_stat, mock_uid, Dead, read, close);
    }

    fn dispose(lease: standalone::PidLease&) -> bool {
        return standalone::retire_pid_with(lease, mock_stat, path_stat, read, unlink, close);
    }
    trace_lifecycle(data, spec, system, lease, claim, dispose);
}

fn trace_lifecycle<Claim, Dispose>(
    data: u8[>..]&, spec: Case, system: System&, lease: standalone::PidLease&) {
    var gate = standalone::PrivilegeGate {
    };

    fn acquire(lease: standalone::PidLease&) -> i64 {
        system.eligible = true;
        let result = Claim(lease);
        acquire_row(data, spec, lease, system);
        return result;
    }

    fn serve() -> bool {
        return !spec.post_failure;
    }

    fn retire(lease: standalone::PidLease&) -> bool {
        if spec.displacement >= 0 && lease.published {
            system.entry = spec.displacement;
        }
        system.content_matches = !spec.change_content;
        let before = system.entry;
        let ok = Dispose(lease);
        release_row(data, spec, lease, system, before);
        return ok;
    }

    fn step(stage: standalone::PrivilegeStage) -> bool {
        if stage == standalone::PrivilegeStage.Verify {
            return spec.verified;
        }
        if stage == standalone::PrivilegeStage.Runtime {
            let result = standalone::pid_lifecycle(lease, spec.pending, acquire, serve, retire);
            if spec.pending {
                assert(result.served);
                assert(result.retired);
            }
            return result.served && result.retired;
        }
        return true;
    }
    let served = standalone::privilege_gate(gate, spec.check, step);
    if spec.post_failure {
        assert(!served);
    }
    if !system.eligible {
        acquire_row(data, spec, lease, system);
        release_row(data, spec, lease, system, system.entry);
    }
    assert(Dispose(lease));
    row(data, "retry", "{\"name\":\"retry\",\"args\":[]}", lease, system, true);
    assert(system.closed == system.acquired);
    assert(!system.stage);
    for opened in system.opened {
        assert(!opened);
    }
}

fn acquire_row(data: u8[>..]&, spec: Case, lease: standalone::PidLease&, system: System) {
    let allowed = spec.failure == 0 && (!spec.foreign || spec.dead);
    row(data, "acquire", str("{\"name\":\"acquire\",\"args\":[", system.eligible, ",", lease.inode >= 0,
        ",", allowed, ",", spec.foreign, ",", lease.dir >= 0, ",", system.closed, "]}"), lease, system, false);
}

fn release_row(data: u8[>..]&, spec: Case, lease: standalone::PidLease&, system: System, before: i64) {
    row(data, spec.name, str("{\"name\":\"release\",\"args\":[", before, ",", system.content_matches, "]}"),
        lease, system, true);
}
