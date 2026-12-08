namespace unix_subject;

import silly from "../../../..";

import std;

struct Case {
    fail: i64 = 0,
    check: bool = false,
    observation: i64 = 1,
    unlink_ok: bool = true,
    label: const u8[:] = "retire",
}

struct Observed {
    published: i64 = 0,
    closed: i64 = 0,
    unlinked: i64 = 0,
    started: bool = false,
}

struct Fixture {
    spec: Case = Case {
    },
    observed: Observed = Observed {
    },
    retiring: bool = false,
    parent_owned: bool = false,
    descriptor_owned: bool = false,
    step: i64 = 0,
}

const FAILURE = -(5 * 256 + 5);

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:],
    result: silly_transport::UnixActivation&, observed: Observed) {
    let stage = match result.stage {
        None => 0,
        Owner => 1,
        Group => 2,
        Parent => 3,
        Socket => 4,
        Bind => 5,
        Capture => 6,
        Ownership => 7,
        Permission => 8,
        Listen => 9,
    };
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"stage\":", stage,
        ",\"published\":", observed.published, ",\"owned\":", result.path.owned,
        ",\"parent\":", result.path.parent.fd >= 0,
        ",\"closed\":", observed.closed, ",\"unlinked\":", observed.unlinked,
        ",\"cleanup_failed\":", result.cleanup_failed,
        ",\"retained\":", result.retained_path, ",\"started\":", observed.started, "}}\n");
}

fn advance(f: Fixture&, next: i64) {
    assert(f.step + 1 == next);
    f.step = next;
}

fn user(f: Fixture&, ids: u64[:]) -> i64 {
    advance(f, 1);
    ids[0] = 100;
    ids[1] = 200;
    return if f.spec.fail == 1 {
        0
    } else {
        1
    };
}

fn group(f: Fixture&, ids: u64[:]) -> i64 {
    advance(f, 2);
    ids[1] = 300;
    return if f.spec.fail == 2 {
        FAILURE
    } else {
        1
    };
}

fn parent(f: Fixture&) -> i64 {
    advance(f, 3);
    if f.spec.fail == 3 {
        return FAILURE;
    }
    f.parent_owned = true;
    return 10;
}

fn socket(f: Fixture&) -> i64 {
    advance(f, 4);
    if f.spec.fail == 4 {
        return FAILURE;
    }
    f.descriptor_owned = true;
    return 11;
}

fn bind(f: Fixture&) -> i64 {
    advance(f, 5);
    return if f.spec.fail == 5 {
        FAILURE
    } else {
        0
    };
}

fn identity(f: Fixture&, id: u64[:]) -> i64 {
    assert(f.parent_owned);
    id[0] = 20;
    id[1] = 21;
    if f.descriptor_owned {
        assert([5, 6, 8].contains(f.step));
        advance(f, f.step + 1);
        if f.spec.fail == 6 {
            return FAILURE;
        }
    } else if f.retiring {
        match f.spec.observation {
            2 => {
                id[1] = 22;
            },
            3 => {
                return 0;
            },
            4 => {
                return FAILURE;
            },
            _ => {
            },
        }
    }
    return 1;
}

fn chown(f: Fixture&, uid: u64, gid: u64) -> i64 {
    advance(f, 8);
    assert(uid == 100);
    assert(gid == 300);
    return if f.spec.fail == 7 {
        FAILURE
    } else {
        0
    };
}

fn chmod(f: Fixture&, mode: i32) -> i64 {
    advance(f, 10);
    assert(mode == 0);
    return if f.spec.fail == 8 {
        FAILURE
    } else {
        0
    };
}

fn listen(f: Fixture&) -> i64 {
    advance(f, 11);
    return if f.spec.fail == 9 {
        FAILURE
    } else {
        0
    };
}

fn close(f: Fixture&, fd: silly_transport::Descriptor&) -> silly_transport::IoResult {
    if fd.fd == 10 {
        assert(f.parent_owned);
        assert(!f.descriptor_owned);
        f.parent_owned = false;
    } else {
        assert(fd.fd == 11);
        assert(f.descriptor_owned);
        f.descriptor_owned = false;
    }
    fd.fd = -1;
    f.observed.closed += 1;
    return silly_transport::IoResult {
        status: silly_transport::IoStatus.Ready
    };
}

fn unlink(f: Fixture&) -> i64 {
    assert(!f.descriptor_owned);
    assert(f.parent_owned);
    f.observed.unlinked += 1;
    return if !f.spec.unlink_ok {
        FAILURE
    } else {
        0
    };
}

fn acquisition(f: Fixture&) -> silly_transport::UnixActivation {
    fn lookup_owner(name: const u8[:], ids: u64[:]) -> i64 {
        return user(f, ids);
    }

    fn lookup_group(name: const u8[:], ids: u64[:]) -> i64 {
        return group(f, ids);
    }

    fn open_parent(name: const u8[:]) -> i64 {
        return parent(f);
    }

    fn open_socket() -> i64 {
        return socket(f);
    }

    fn bind_socket(fd: i32, path: const u8[:]) -> i64 {
        return bind(f);
    }

    fn read_identity(fd: i32, path: const u8[:], id: u64[:]) -> i64 {
        return identity(f, id);
    }

    fn set_owner(fd: i32, path: const u8[:], uid: u64, gid: u64) -> i64 {
        return chown(f, uid, gid);
    }

    fn set_mode(fd: i32, path: const u8[:], mode: i32) -> i64 {
        return chmod(f, mode);
    }

    fn start_listen(fd: i32) -> i64 {
        return listen(f);
    }

    fn close_fd(fd: silly_transport::Descriptor&) -> silly_transport::IoResult {
        return close(f, fd);
    }

    fn unlink_path(fd: i32, path: const u8[:]) -> i64 {
        return unlink(f);
    }
    return silly_transport::acquire_unix_with("/tmp/socket", "owner", "group", 0, f.spec.check,
        lookup_owner, lookup_group, open_parent, open_socket, bind_socket, read_identity, set_owner,
        set_mode, start_listen, close_fd, unlink_path);
}

fn retire(f: Fixture&, result: silly_transport::UnixActivation&) {
    fn close_fd(fd: silly_transport::Descriptor&) -> silly_transport::IoResult {
        return close(f, fd);
    }

    fn read_identity(fd: i32, path: const u8[:], id: u64[:]) -> i64 {
        return identity(f, id);
    }

    fn unlink_path(fd: i32, path: const u8[:]) -> i64 {
        return unlink(f);
    }
    silly_transport::retire_unix_with(result, close_fd, read_identity, unlink_path);
}

fn trace(data: u8[>..]&, spec: Case) {
    var f = Fixture {
        spec: spec,
        ..
    };
    var result = silly_transport::UnixActivation {
    };
    row(data, "init", "[]", result, f.observed);
    result = acquisition(f);
    let expected_steps = [11, 1, 2, 3, 4, 5, 6, 8, 10, 11];
    assert(f.step == expected_steps[spec.fail]);
    var handed = silly_transport::take_unix_listener(result);
    f.observed.published = if handed.fd >= 0 {
        1
    } else {
        0
    };
    f.observed.started = true;
    row(data, "acquire", str("{\"name\":\"acquire\",\"args\":[", spec.fail, ",", spec.check, ",", spec.unlink_ok,
        "]}"), result, f.observed);
    assert(f.parent_owned == result.path.owned);
    assert(f.descriptor_owned == (f.observed.published == 1));
    if handed.fd >= 0 {
        let done = close(f, handed);
        assert(done.status == silly_transport::IoStatus.Ready);
    }
    f.retiring = true;
    f.observed.published = 0;
    let action = str("{\"name\":\"retire\",\"args\":[", spec.observation, ",", spec.unlink_ok, "]}");
    retire(f, result);
    row(data, spec.label, action, result, f.observed);
    retire(f, result);
    row(data, "repeat", action, result, f.observed);
    assert(!f.parent_owned);
    assert(!f.descriptor_owned);
}
