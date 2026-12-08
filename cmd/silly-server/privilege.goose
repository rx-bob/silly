namespace standalone;

import silly from "../..";

import os;
import std;

import directives;
import prepare;
import privilege_gate;

extern fn silly_privilege_ids(output: u64[:]) -> i64;

extern fn silly_privilege_exclusive() -> i64;

extern fn silly_privilege_clear_groups() -> i64;

extern fn silly_privilege_gid(id: u64) -> i64;

extern fn silly_privilege_uid(id: u64) -> i64;

extern fn silly_privilege_primary_group_only(id: u64) -> i64;

extern fn silly_privilege_capabilities(output: u64[:]) -> i64;

extern fn silly_privilege_cap_prepare(retain: i32) -> i64;

extern fn silly_privilege_cap_reduce(retain: i32) -> i64;

struct ServiceIdentity {
    uid: u64 = 0,
    gid: u64 = 0,
    drop: bool = false,
}

fn privilege_error(path: const u8[:], mark: PrepareResult, message: const u8[:], error: i64) -> bool {
    if mark.source.len > 0 {
        write_stderr(str(mark.source, ":", mark.line, ":", mark.column, ": "));
    } else {
        write_stderr(str(path, ": "));
    }
    write_stderr(message);
    if error != 0 {
        write_stderr(str(" (system error ", error, ")"));
    }
    if mark.parent_source.len > 0 {
        write_stderr(str(" (included from ", mark.parent_source, ":", mark.parent_line, ")"));
    }
    write_stderr("\n");
    return false;
}

fn select_identity(path: const u8[:], prepared: PreparedSite&, identity: ServiceIdentity&) -> bool {
    var ids: u64[6] = [0; 6];
    let error = silly_privilege_ids(ids);
    if error != 0 {
        return privilege_error(path, prepared.user_origin, "user: launcher identity read failed", error);
    }
    if !privilege_ids_match(ids, ids[0], ids[3]) {
        return privilege_error(path, prepared.user_origin, "user: inconsistent launcher IDs", 0);
    }
    identity.uid = ids[0];
    identity.gid = ids[3];
    identity.drop = ids[0] == 0;
    if identity.drop || prepared.user_name.len > 0 {
        var target: u64[2] = [0; 2];
        let found = if prepared.user_name.len == 0 {
            silly_transport::silly_unix_user("nobody", target)
        } else {
            silly_transport::silly_unix_user(prepared.user_name, target)
        };
        let lookup = silly_transport::decoded(found);
        if lookup.status != silly_transport::IoStatus.Ready || lookup.count != 1 {
            let message = if lookup.error == silly_transport::silly_unix_account_buffer_error() {
                "user: service account lookup buffer limit"
            } else if lookup.error == 0 {
                "user: service account not found"
            } else {
                "user: service account lookup failed"
            };
            return privilege_error(path, prepared.user_origin, message, lookup.error);
        }
        if target[0] == 0 {
            return privilege_error(path, prepared.user_origin, "user: privileged service account rejected", 0);
        }
        if !identity.drop && (identity.uid != target[0] || identity.gid != target[1]) {
            return privilege_error(path, prepared.user_origin, "user: service account does not match launcher", 0);
        }
        identity.uid = target[0];
        identity.gid = target[1];
    }
    if capability_directive_supported() {
        var caps: u64[6] = [0; 6];
        let caps_error = silly_privilege_capabilities(caps);
        if caps_error != 0 {
            return privilege_error(path, prepared.capabilities_origin,
                "capabilities: launcher read failed", caps_error);
        }
        if !privilege_retention_authorized(prepared.retain_bind_service, caps[0], caps[1]) {
            return privilege_error(path, prepared.capabilities_origin,
                "capabilities: requested bind capability unavailable", 0);
        }
    }
    return true;
}

fn apply_privilege_stage(path: const u8[:], prepared: PreparedSite&, identity: ServiceIdentity,
    stage: PrivilegeStage) -> bool {
    let retain: i32 = if prepared.retain_bind_service {
        1
    } else {
        0
    };
    var error: i64 = 0;
    var message: const u8[:] = "";
    match stage {
        Exclusive => {
            error = silly_privilege_exclusive();
            message = "user: exclusive startup thread verification failed";
        },
        CapabilityPrepare => {
            let preserve: i32 = if identity.drop {
                retain
            } else {
                0
            };
            error = silly_privilege_cap_prepare(preserve);
            message = "capabilities: preparation failed";
        },
        Groups => {
            if identity.drop {
                error = silly_privilege_clear_groups();
            }
            message = "user: supplementary groups reduction failed";
        },
        Gid => {
            if identity.drop {
                error = silly_privilege_gid(identity.gid);
            }
            message = "user: primary GID reduction failed";
        },
        Uid => {
            if identity.drop {
                error = silly_privilege_uid(identity.uid);
            }
            message = "user: UID reduction failed";
        },
        CapabilityReduce => {
            error = silly_privilege_cap_reduce(retain);
            message = "capabilities: reduction failed";
        },
        Verify => {
            return verify_identity(path, prepared, identity);
        },
        _ => {
            return false;
        },
    };
    if error != 0 {
        let mark = if stage == PrivilegeStage.CapabilityPrepare || stage == PrivilegeStage.CapabilityReduce {
            prepared.capabilities_origin
        } else {
            prepared.user_origin
        };
        return privilege_error(path, mark, message, error);
    }
    return true;
}

fn verify_identity(path: const u8[:], prepared: PreparedSite&, identity: ServiceIdentity) -> bool {
    let exclusive = silly_privilege_exclusive();
    if exclusive != 0 {
        return privilege_error(path, prepared.user_origin, "user: final startup thread verification failed", exclusive);
    }
    var ids: u64[6] = [0; 6];
    let error = silly_privilege_ids(ids);
    if error != 0 || !privilege_ids_match(ids, identity.uid, identity.gid) || identity.uid == 0 {
        return privilege_error(path, prepared.user_origin, "user: credential verification failed", error);
    }
    if identity.drop {
        let groups = silly_privilege_primary_group_only(identity.gid);
        if groups != 0 {
            return privilege_error(path, prepared.user_origin,
                "user: supplementary groups verification failed", groups);
        }
    }
    if capability_directive_supported() {
        var caps: u64[6] = [0; 6];
        let expected: u64 = if prepared.retain_bind_service {
            BIND_SERVICE_CAPABILITY
        } else {
            0
        };
        let caps_error = silly_privilege_capabilities(caps);
        if caps_error != 0 || caps[0] != expected || caps[1] != expected || caps[2] != 0
            || caps[3] != 0 || caps[4] != 1 || caps[5] != 0 {
            return privilege_error(path, prepared.capabilities_origin, "capabilities: verification failed", caps_error);
        }
    }
    return true;
}
