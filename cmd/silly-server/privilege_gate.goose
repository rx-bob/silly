namespace standalone;

enum PrivilegeStage {
    Select,
    Bind,
    Exclusive,
    CapabilityPrepare,
    Groups,
    Gid,
    Uid,
    CapabilityReduce,
    Verify,
    Runtime,
    Release,
}

struct PrivilegeGate {
    terminal: bool = false,
    acquired: bool = false,
    verified: bool = false,
    admitted: bool = false,
}

fn privilege_gate<Step>(gate: PrivilegeGate&, check_only: bool) -> bool {
    if gate.terminal || gate.acquired || gate.verified || gate.admitted {
        return false;
    }
    gate.terminal = true;
    if !Step(PrivilegeStage.Select) || !Step(PrivilegeStage.Bind) {
        return false;
    }
    gate.acquired = true;
    if check_only {
        gate.acquired = false;
        return Step(PrivilegeStage.Release);
    }
    var ok = Step(PrivilegeStage.Exclusive) && Step(PrivilegeStage.CapabilityPrepare)
        && Step(PrivilegeStage.Groups) && Step(PrivilegeStage.Gid) && Step(PrivilegeStage.Uid)
        && Step(PrivilegeStage.CapabilityReduce) && Step(PrivilegeStage.Verify);
    gate.verified = ok;
    if ok {
        gate.admitted = true;
        ok = Step(PrivilegeStage.Runtime);
    }
    let released = Step(PrivilegeStage.Release);
    gate.acquired = false;
    return ok && released;
}

const BIND_SERVICE_CAPABILITY: u64 = 1024;

fn privilege_retention_authorized(requested: bool, effective: u64, permitted: u64) -> bool {
    return !requested || ((effective & BIND_SERVICE_CAPABILITY) != 0
        && (permitted & BIND_SERVICE_CAPABILITY) != 0);
}

fn privilege_ids_match(ids: const u64[:], uid: u64, gid: u64) -> bool {
    return ids.len == 6 && ids[0] == uid && ids[1] == uid && ids[2] == uid
        && ids[3] == gid && ids[4] == gid && ids[5] == gid;
}
