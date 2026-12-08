namespace silly_transport;

import src.transport.transport;

enum UnixStage {
    None,
    Owner,
    Group,
    Parent,
    Socket,
    Bind,
    Capture,
    Ownership,
    Permission,
    Listen,
}

struct UnixPath {
    parent: Descriptor = Descriptor {
    },
    name: u8[..108] = [],
    identity: u64[2] = [0; 2],
    owned: bool = false,
}

struct UnixActivation {
    listener: Descriptor = Descriptor {
    },
    path: UnixPath = UnixPath {
    },
    stage: UnixStage = UnixStage.None,
    error: i32 = 0,
    cleanup_error: i32 = 0,
    cleanup_failed: bool = false,
    retained_path: bool = false,
}

extern fn silly_unix_account_buffer_error() -> i32;

extern fn silly_unix_path_limit() -> i32;

extern fn silly_unix_socket() -> i64;

extern fn silly_unix_bind(fd: i32, path: const u8[:]) -> i64;

extern fn silly_unix_parent(path: const u8[:]) -> i64;

extern fn silly_unix_identity(parent: i32, name: const u8[:], identity: u64[:]) -> i64;

extern fn silly_unix_chown(parent: i32, name: const u8[:], uid: u64, gid: u64) -> i64;

extern fn silly_unix_chmod(parent: i32, name: const u8[:], mode: i32) -> i64;

extern fn silly_unix_unlink(parent: i32, name: const u8[:]) -> i64;

extern fn silly_unix_listen(fd: i32) -> i64;

extern fn silly_unix_user(name: const u8[:], ids: u64[:]) -> i64;

extern fn silly_unix_group(name: const u8[:], ids: u64[:]) -> i64;

fn record_cleanup(result: UnixActivation&, error: i32) {
    if !result.cleanup_failed {
        result.cleanup_failed = true;
        result.cleanup_error = error;
    }
}

fn retire_unix_with<Close, Identity, Unlink>(result: UnixActivation&) {
    if result.listener.fd >= 0 {
        let closed = Close(result.listener);
        if closed.status != IoStatus.Ready {
            record_cleanup(result, closed.error);
        }
    }
    if result.path.owned {
        result.path.owned = false;
        var current: u64[2] = [0; 2];
        let found = decoded(Identity(result.path.parent.fd, result.path.name, current));
        if found.status != IoStatus.Ready {
            record_cleanup(result, found.error);
            result.retained_path = true;
        } else if found.count == 1 && current == result.path.identity {
            let removed = decoded(Unlink(result.path.parent.fd, result.path.name));
            if removed.status != IoStatus.Ready {
                record_cleanup(result, removed.error);
                result.retained_path = true;
            }
        }
    }
    if result.path.parent.fd >= 0 {
        let closed = Close(result.path.parent);
        if closed.status != IoStatus.Ready {
            record_cleanup(result, closed.error);
        }
    }
}

fn retire_unix(result: UnixActivation&) {
    retire_unix_with(result, close, silly_unix_identity, silly_unix_unlink);
}

fn take_unix_listener(result: UnixActivation&) -> Descriptor {
    let descriptor = result.listener;
    result.listener.fd = -1;
    return descriptor;
}

fn unix_same<Identity>(path: UnixPath&) -> IoResult {
    var current: u64[2] = [0; 2];
    let found = decoded(Identity(path.parent.fd, path.name, current));
    if found.status == IoStatus.Ready && found.count == 1 && current == path.identity {
        return found;
    }
    return IoResult {
        status: IoStatus.SystemError,
        error: found.error,
        ..
    };
}

fn unix_filename_offset(name: u8[:]) -> i64 {
    var start = 0;
    for index in name.len {
        if name[index] == '/' {
            start = index + 1;
        }
    }
    return start;
}

fn valid_unix_path(name: u8[:]) -> bool {
    if name.len == 0 || name.len > silly_unix_path_limit() || name.contains(0) {
        return false;
    }
    let final = name[unix_filename_offset(name)..];
    return final.len != 0 && final != "." && final != "..";
}

fn valid_unix_account(name: u8[:]) -> bool {
    return name.len <= 255 && !name.contains(0);
}

fn lookup_unix_accounts<User, Group>(result: UnixActivation&, owner: u8[:],
    group: u8[:], ids: u64[:]) -> bool {
    if owner.len > 0 {
        let lookup = decoded(User(owner, ids));
        if lookup.status != IoStatus.Ready || lookup.count != 1 {
            result.stage = UnixStage.Owner;
            result.error = lookup.error;
            return false;
        }
    }
    if group.len > 0 {
        let lookup = decoded(Group(group, ids));
        if lookup.status != IoStatus.Ready || lookup.count != 1 {
            result.stage = UnixStage.Group;
            result.error = lookup.error;
            return false;
        }
    }
    return true;
}

fn capture_unix_path<Parent, Socket, Bind, Identity>(result: UnixActivation&, name: u8[:]) -> bool {
    let start = unix_filename_offset(name);
    let parent_name = if start == 0 {
        "."
    } else {
        name[..start]
    };
    result.path.name.append(name[start..]);
    let parent = opened(Parent(parent_name));
    if parent.status != IoStatus.Ready {
        result.stage = UnixStage.Parent;
        result.error = parent.error;
        return false;
    }
    result.path.parent = parent.descriptor;
    let socket = opened(Socket());
    if socket.status != IoStatus.Ready {
        result.stage = UnixStage.Socket;
        result.error = socket.error;
        return false;
    }
    result.listener = socket.descriptor;
    let bound = decoded(Bind(result.listener.fd, name));
    if bound.status != IoStatus.Ready {
        result.stage = UnixStage.Bind;
        result.error = bound.error;
        return false;
    }
    let captured = decoded(Identity(result.path.parent.fd, result.path.name, result.path.identity));
    if captured.status != IoStatus.Ready || captured.count != 1 {
        result.retained_path = true;
        result.stage = UnixStage.Capture;
        result.error = captured.error;
        return false;
    }
    result.path.owned = true;
    return true;
}

fn set_unix_metadata<Identity, Chown, Chmod>(result: UnixActivation&, ids: u64[:],
    has_owner: bool, permission: i32) -> bool {
    if has_owner {
        let same = unix_same(result.path, Identity);
        if same.status != IoStatus.Ready {
            result.stage = UnixStage.Ownership;
            result.error = same.error;
            return false;
        }
        let changed = decoded(Chown(result.path.parent.fd, result.path.name, ids[0], ids[1]));
        if changed.status != IoStatus.Ready {
            result.stage = UnixStage.Ownership;
            result.error = changed.error;
            return false;
        }
    }
    if permission >= 0 {
        let same = unix_same(result.path, Identity);
        if same.status != IoStatus.Ready {
            result.stage = UnixStage.Permission;
            result.error = same.error;
            return false;
        }
        let changed = decoded(Chmod(result.path.parent.fd, result.path.name, permission));
        if changed.status != IoStatus.Ready {
            result.stage = UnixStage.Permission;
            result.error = changed.error;
            return false;
        }
    }
    return true;
}

fn acquire_unix_with<User, Group, Parent, Socket, Bind, Identity, Chown, Chmod, Listen, Close, Unlink>(
    name: const u8[:], owner: const u8[:], group: const u8[:], permission: i32, check_only: bool) -> UnixActivation {
    var result = UnixActivation {
    };
    var ids: u64[2] = [0; 2];
    if !valid_unix_path(name) {
        result.stage = UnixStage.Bind;
        return result;
    }
    if !valid_unix_account(owner) {
        result.stage = UnixStage.Owner;
        return result;
    }
    if !valid_unix_account(group) || (group.len > 0 && owner.len == 0) {
        result.stage = UnixStage.Group;
        return result;
    }
    if permission < - 1 || permission > 511 {
        result.stage = UnixStage.Permission;
        return result;
    }
    if !lookup_unix_accounts(result, owner, group, ids, User, Group) {
        return result;
    }
    if !capture_unix_path(result, name, Parent, Socket, Bind, Identity)
        || !set_unix_metadata(result, ids, owner.len > 0, permission, Identity, Chown, Chmod) {
        retire_unix_with(result, Close, Identity, Unlink);
        return result;
    }
    let listening = decoded(Listen(result.listener.fd));
    if listening.status != IoStatus.Ready {
        result.stage = UnixStage.Listen;
        result.error = listening.error;
    }
    if check_only || result.stage != UnixStage.None {
        retire_unix_with(result, Close, Identity, Unlink);
    }
    return result;
}

fn acquire_unix(name: const u8[:], owner: const u8[:], group: const u8[:], permission: i32,
    check_only: bool) -> UnixActivation {
    return acquire_unix_with(name, owner, group, permission, check_only, silly_unix_user, silly_unix_group,
        silly_unix_parent, silly_unix_socket, silly_unix_bind, silly_unix_identity, silly_unix_chown,
        silly_unix_chmod, silly_unix_listen, close, silly_unix_unlink);
}
