namespace privilege_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import std;

import cli.activation;
import cli.privilege_gate;

struct Case {
    name: const u8[:] = "",
    check_only: bool = false,
    requested: bool = false,
    authorized: bool = true,
    selected: bool = true,
    identity_valid: bool = true,
    drop_identity: bool = true,
    unix_listener: bool = false,
    listener_count: i64 = 2,
    handoff_runtime: bool = true,
    fail_stage: i64 = -1,
}

struct Trace {
    gate: standalone::PrivilegeGate = standalone::PrivilegeGate {
    },
    activation: standalone::SiteActivation = standalone::SiteActivation {
    },
    spec: Case = Case {
    },
    phase: i64 = 0,
    bound: bool = false,
    binds: i64 = 0,
    mutations: i64 = 0,
    runtime: i64 = 0,
    releases: i64 = 0,
    failed: bool = false,
    pending: bool = false,
    pending_stage: i64 = -1,
    pending_success: bool = false,
    moved: i64 = 0,
    closed: i64 = 0,
    retired: i64 = 0,
    release_started: bool = false,
    owned: i64 = 0,
    owned_fds: i32[..8] = [],
    closed_fds: i32[..8] = [],
}

fn stage_id(stage: standalone::PrivilegeStage) -> i64 {
    return match stage {
        Select => 0,
        Bind => 1,
        Exclusive => 2,
        CapabilityPrepare => 3,
        Groups => 4,
        Gid => 5,
        Uid => 6,
        CapabilityReduce => 7,
        Verify => 8,
        Runtime => 9,
        Release => 10,
    };
}

fn next_phase(stage: i64, success: bool, check_only: bool) -> i64 {
    if stage == 0 {
        return if success {
            1
        } else {
            11
        };
    }
    if stage == 1 {
        if !success {
            return 11;
        }
        return if check_only {
            10
        } else {
            2
        };
    }
    if stage >= 2 && stage <= 7 {
        return if success {
            stage + 1
        } else {
            10
        };
    }
    if stage == 8 {
        return if success {
            9
        } else {
            10
        };
    }
    if stage == 9 {
        return 10;
    }
    return 11;
}

fn emit(data: u8[>..]&, label: const u8[:], action: const u8[:], trace: Trace&) {
    format(data, label, "\t", action,
        "\t{\"status\":\"accepted\",\"state\":{\"phase\":", trace.phase,
        ",\"terminal\":", trace.gate.terminal, ",\"acquired\":", trace.gate.acquired,
        ",\"verified\":", trace.gate.verified, ",\"admitted\":", trace.gate.admitted,
        ",\"failed\":", trace.failed, ",\"check_only\":", trace.spec.check_only,
        ",\"requested\":", trace.spec.requested, ",\"authorized\":", trace.spec.authorized,
        ",\"selected\":", trace.spec.selected, ",\"bound\":", trace.bound,
        ",\"drop_identity\":", trace.spec.drop_identity,
        ",\"listener_count\":", trace.spec.listener_count,
        ",\"has_unix\":", trace.spec.unix_listener,
        ",\"handoff_runtime\":", trace.spec.handoff_runtime,
        ",\"binds\":", trace.binds, ",\"mutations\":", trace.mutations,
        ",\"runtime\":", trace.runtime, ",\"releases\":", trace.releases,
        ",\"owned\":", trace.owned,
        ",\"moved\":", trace.moved, ",\"closed\":", trace.closed,
        ",\"retired\":", trace.retired, "}}\n");
}

fn remember_owned(trace: Trace&, fd: i32) {
    assert(!trace.owned_fds.contains(fd));
    trace.owned_fds.push(fd);
}

fn fake_close(trace: Trace&, descriptor: silly_transport::Descriptor&) -> bool {
    assert(descriptor.fd >= 0);
    assert(trace.owned_fds.contains(descriptor.fd));
    assert(!trace.closed_fds.contains(descriptor.fd));
    trace.closed_fds.push(descriptor.fd);
    trace.closed += 1;
    descriptor.fd = -1;
    return !(trace.release_started && trace.spec.fail_stage == 10);
}

fn fake_retire(trace: Trace&, unix: silly_transport::UnixActivation&) -> bool {
    assert(unix.path.owned);
    assert(unix.path.parent.fd >= 0);
    trace.retired += 1;
    let ok = fake_close(trace, unix.path.parent);
    unix.path.owned = false;
    return ok;
}

fn bind_resources(trace: Trace&) {
    trace.activation.ready = true;
    if trace.spec.check_only {
        return;
    }
    let count = if trace.spec.unix_listener {
        1
    } else {
        trace.spec.listener_count
    };
    for index in count {
        let fd = (300 + index) as i32;
        trace.activation.listeners.push(silly_transport::Descriptor {
                fd: fd
            });
        remember_owned(trace, fd);
        trace.owned += 1;
    }
    if trace.spec.unix_listener {
        let parent_fd: i32 = 401;
        trace.activation.unix.path.parent.fd = parent_fd;
        trace.activation.unix.path.name.append("http.sock");
        trace.activation.unix.path.identity = [11, 22];
        trace.activation.unix.path.owned = true;
        remember_owned(trace, parent_fd);
    }
}

fn assert_all_retired(trace: Trace&) {
    assert(trace.closed_fds.len == trace.owned_fds.len);
    for fd in trace.owned_fds {
        assert(trace.closed_fds.contains(fd));
    }
}

fn configure_trace(data: u8[>..]&, trace: Trace&, spec: Case) {
    trace.spec.authorized = false;
    trace.spec.selected = false;
    trace.spec.drop_identity = false;
    trace.spec.listener_count = 0;
    trace.spec.handoff_runtime = false;
    emit(data, "init", "[]", trace);
    trace.spec = spec;
    let configure = str("{\"name\":\"configure\",\"args\":[", spec.check_only, ",",
        spec.requested, ",", spec.authorized, ",", spec.selected, ",", spec.drop_identity,
        ",", spec.listener_count, ",", spec.unix_listener, ",", spec.handoff_runtime, "]}");
    emit(data, "configure", configure, trace);
}

fn finish_trace(data: u8[>..]&, trace: Trace&, spec: Case, served: bool) {
    flush_pending(data, trace);
    trace.phase = 11;
    emit(data, spec.name, "{\"name\":\"finish\",\"args\":[]}", trace);
    assert_all_retired(trace);
    if spec.name == "success" || spec.name == "same_user" || spec.name == "retained"
        || spec.name == "unix_success" {
        assert(served);
    } else if spec.name == "runtime_failure" || spec.name == "post_handoff_failure"
        || spec.name == "release_failure" || spec.name == "close_failure" {
        assert(!served);
    } else if spec.check_only {
        assert(served);
    } else {
        assert(!served);
    }
}

fn flush_pending(data: u8[>..]&, trace: Trace&) {
    if trace.pending {
        let action = str("{\"name\":\"stage\",\"args\":[", trace.pending_stage, ",", trace.pending_success, "]}");
        trace.phase = next_phase(trace.pending_stage, trace.pending_success, trace.spec.check_only);
        emit(data, "stage", action, trace);
    }
}

fn apply_step(trace: Trace&, stage: standalone::PrivilegeStage) -> bool {
    let id = stage_id(stage);
    var success = id != trace.spec.fail_stage;
    if id == 0 {
        var effective: u64 = 0;
        if trace.spec.authorized {
            effective = standalone::BIND_SERVICE_CAPABILITY;
        }
        let permitted: u64 = effective;
        let authorized = standalone::privilege_retention_authorized(
            trace.spec.requested, effective, permitted);
        success = trace.spec.selected && authorized;
    } else if id == 8 {
        let observed_uid: u64 = if trace.spec.identity_valid {
            42
        } else {
            99
        };
        let ids: u64[6] = [observed_uid, observed_uid, observed_uid, 73, 73, 73];
        success = standalone::privilege_ids_match(ids, 42, 73);
    }
    success = success && id != trace.spec.fail_stage;
    trace.pending = true;
    trace.pending_stage = id;
    trace.pending_success = success;
    if !success {
        trace.failed = true;
    }
    if id == 1 {
        trace.binds += 1;
        trace.bound = success;
    } else if success && (id == 3 || id == 7 || (trace.spec.drop_identity && id >= 4 && id <= 6)) {
        trace.mutations += 1;
    } else if id == 9 {
        trace.runtime += 1;
    } else if id == 10 {
        trace.releases += 1;
    }
    return success;
}

fn trace(data: u8[>..]&, spec: Case) {
    var state = Trace {
    };
    configure_trace(data, state, spec);

    fn close_resource(descriptor: silly_transport::Descriptor&) -> bool {
        return fake_close(state, descriptor);
    }

    fn retire_resource(unix: silly_transport::UnixActivation&) -> bool {
        return fake_retire(state, unix);
    }

    fn step(stage: standalone::PrivilegeStage) -> bool {
        flush_pending(data, state);
        let id = stage_id(stage);
        var success = apply_step(state, stage);
        if id == 1 && success {
            bind_resources(state);
        } else if id == 9 && spec.handoff_runtime && state.activation.listeners.len > 0 {
            let moved = silly::take_stream_listener_set(state.activation.listeners);
            state.moved += moved.len;
            state.owned = 0;
            for index in state.activation.listeners.len {
                assert(state.activation.listeners[index].fd == -1);
            }
            for index in moved.len {
                success = close_resource(moved[index]) && success;
            }
        } else if id == 10 {
            state.release_started = true;
            success = standalone::retire_site_resources(state.activation, close_resource, retire_resource)
                && success;
            for index in state.activation.listeners.len {
                assert(state.activation.listeners[index].fd == -1);
            }
            if state.activation.unix.path.parent.fd >= 0 {
                assert(false);
            }
            state.owned = 0;
        }
        state.pending_success = success;
        state.failed = state.failed || !success;
        return success;
    }

    let served = standalone::privilege_gate(state.gate, spec.check_only, step);
    finish_trace(data, state, spec, served);
    let retried = standalone::privilege_gate(state.gate, spec.check_only, step);
    assert(!retried);
    emit(data, "retry", "{\"name\":\"retry\",\"args\":[]}", state);
}

fn check_gate_rejections() {
    var calls = 0;
    fn no_step(stage: standalone::PrivilegeStage) -> bool {
        calls += 1;
        return false;
    }
    for rejected in[
        standalone::PrivilegeGate {
            acquired: true, ..
        },
        standalone::PrivilegeGate {
            verified: true,
            ..
        },
        standalone::PrivilegeGate {
            admitted: true,
            ..
        },
    ] {
        var gate = rejected;
        assert(!standalone::privilege_gate(gate, false, no_step));
        assert(calls == 0);
    }
}
