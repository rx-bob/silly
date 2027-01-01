namespace resolver_subject;

import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import cli.config;
import silly.src.transport.listen_endpoints;
import silly.src.transport.transport;

const ACTIVE_FAULT: i64 = 0;
const BASE_HOST_YAML_A: const u8[:] = "hosts:\n  \"127.0.0.1:8080\":\n    listen:\n";
const BASE_HOST_YAML_B: const u8[:] = "      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n";

struct HostValidationState {
    ok: bool = false,
    is_numeric: bool = false,
    family: i64 = 0,
    endpoint_count: i64 = 0,
}

struct SlotLifecycleState {
    workers_spawned: i64 = 0,
    active_slots: i64 = 0,
    stale_dropped: bool = false,
    safe: bool = true,
}

struct PolicyState {
    accepted: bool = false,
    threads: i64 = 0,
    bounded: bool = true,
}

struct ReplayTag {
}

struct ReplayBarrier {
    port: i32 = 0,
}

struct ReplayRelease {
    id: i64 = 0,
}

fn replay_mock_resolve(host: const u8[:], port: i32) -> silly::ResolveOutput {
    assert(qput(ReplayBarrier {
        port: port,
    }));
    let _ = qget<ReplayRelease>();
    var out = silly::ResolveOutput {
    };
    var ep = silly_transport::Endpoint {
        family: 4,
        port: port,
        ..
    };
    ep.address[0] = 127;
    ep.address[3] = 1;
    out.endpoints.push(ep);
    return out;
}

thread_fn replay_mock_worker(start: silly::ResolverWorkerStart) {
    silly::resolver_worker_loop<ReplayTag>(start, replay_mock_resolve);
}

fn wait_event(r: silly::Resolver<ReplayTag>&, ev: silly::ResolverEvent&) -> bool {
    let wake = silly::resolver_wake_descriptor(r);
    let fds: i32[1] = [wake.fd];
    let interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    for step in 50 {
        let now = silly_transport::monotonic_ms().count;
        if silly::resolver_poll_with(r, now, ev, replay_mock_worker) {
            return true;
        }
        let _ = silly_transport::poll(fds, interests, events, 50);
    }
    return false;
}

fn eval_authority_host(authority: const u8[:]) -> HostValidationState {
    let auth = silly::parse_resolver_authority(authority);
    if !auth.ok {
        return HostValidationState {
        };
    }
    var ep = silly_transport::Endpoint {
    };
    let kind = silly::classify_resolver_host(auth.host[..], auth.port, ep);
    if kind == silly::HostClassify.Numeric {
        return HostValidationState {
            ok: true,
            is_numeric: true,
            family: ep.family,
            endpoint_count: 1,
        };
    }
    if kind == silly::HostClassify.Hostname {
        return HostValidationState {
            ok: true,
            is_numeric: false,
            family: 0,
            endpoint_count: 0,
        };
    }
    return HostValidationState {
    };
}

fn eval_dedup_case() -> HostValidationState {
    var eps: silly_transport::Endpoint[..silly::RESOLVER_ENDPOINTS_MAX] = [];
    var truncated = false;
    var mapped = silly_transport::Endpoint {
        family: 6,
        port: 443,
        scope: 1,
        ..
    };
    mapped.address[10] = 255;
    mapped.address[11] = 255;
    mapped.address[12] = 127;
    mapped.address[15] = 1;
    silly::append_unique_endpoint(eps, mapped, truncated);
    var v4 = silly_transport::Endpoint {
        family: 4,
        port: 443,
        ..
    };
    v4.address[0] = 127;
    v4.address[3] = 1;
    silly::append_unique_endpoint(eps, v4, truncated);
    var v6 = silly_transport::Endpoint {
        family: 6,
        port: 443,
        ..
    };
    v6.address[0] = 32;
    v6.address[15] = 1;
    silly::append_unique_endpoint(eps, v6, truncated);
    silly::append_unique_endpoint(eps, v6, truncated);
    return HostValidationState {
        ok: true,
        is_numeric: false,
        family: eps[0].family,
        endpoint_count: eps.len,
    };
}

fn run_host_case(case_id: i64) -> HostValidationState {
    if case_id == 0 {
        return eval_authority_host("127.0.0.1:443");
    }
    if case_id == 1 {
        return eval_authority_host("[::1]:443");
    }
    if case_id == 2 {
        var st = eval_authority_host("[::ffff:127.0.0.1]:443");
        if ACTIVE_FAULT == 2 {
            st.family = 6;
        }
        return st;
    }
    if case_id == 3 {
        var st = eval_authority_host(":80");
        if ACTIVE_FAULT == 1 {
            st.ok = true;
        }
        return st;
    }
    if case_id == 4 {
        return eval_authority_host("fe80::1%eth0:80");
    }
    if case_id == 5 {
        var st = eval_authority_host("::1:443");
        if ACTIVE_FAULT == 3 {
            st.ok = true;
        }
        return st;
    }
    if case_id == 6 {
        return eval_authority_host("2130706433:80");
    }
    if case_id == 7 {
        return eval_authority_host("example.com:0");
    }
    if case_id == 8 {
        return eval_authority_host("example.com:443");
    }
    return eval_dedup_case();
}

fn init_replay_resolver(r: silly::Resolver<ReplayTag>&, timeout_ms: i64) {
    qlimit<ReplayBarrier>(8);
    qlimit<ReplayRelease>(8);
    assert(silly::resolver_init(r, silly::ResolverOptions {
        max_threads: 1,
        max_pending: 2,
        timeout_ms: timeout_ms,
        ..
    }).ok);
}

fn run_slot_case_basic(case_id: i64) -> SlotLifecycleState {
    var r = silly::Resolver<ReplayTag> {
    };
    init_replay_resolver(r, 5000);
    let now = silly_transport::monotonic_ms().count;
    if case_id == 0 {
        let sub = silly::resolver_submit_with(r, "127.0.0.1", 443, now, 1, replay_mock_worker);
        let spawned = if ACTIVE_FAULT == 4 {
            1
        } else {
            r.spawned_workers
        };
        let safe = sub.kind == silly::ResolverSubmitKind.Immediate && r.active_count == 0;
        let _ = silly::resolver_stop(r);
        return SlotLifecycleState {
            workers_spawned: spawned,
            active_slots: 0,
            stale_dropped: false,
            safe: safe,
        };
    }
    if case_id == 1 {
        let sub = silly::resolver_submit_with(r, "a.example", 1001, now, 1, replay_mock_worker);
        let _ = qget<ReplayBarrier>();
        assert(qput(ReplayRelease {
            id: 1,
        }));
        var ev = silly::ResolverEvent {
        };
        let got = wait_event(r, ev);
        let spawned = r.spawned_workers;
        let active = r.active_count;
        let _ = silly::resolver_stop(r);
        return SlotLifecycleState {
            workers_spawned: spawned,
            active_slots: active,
            stale_dropped: false,
            safe: sub.kind == silly::ResolverSubmitKind.Pending && got && ev.user_data == 1,
        };
    }
    let _ = silly::resolver_submit_with(r, "a.example", 1001, now, 1, replay_mock_worker);
    let _ = silly::resolver_submit_with(r, "b.example", 1002, now, 2, replay_mock_worker);
    let s3 = silly::resolver_submit_with(r, "c.example", 1003, now, 3, replay_mock_worker);
    let _ = qget<ReplayBarrier>();
    assert(qput(ReplayRelease {
        id: 1,
    }));
    let spawned = r.spawned_workers;
    let active = r.active_count;
    let safe = if ACTIVE_FAULT == 5 {
        false
    } else {
        s3.kind == silly::ResolverSubmitKind.Rejected && s3.status == silly::ResolverStatus.QueueFull
    };
    let _ = silly::resolver_stop(r);
    return SlotLifecycleState {
        workers_spawned: spawned,
        active_slots: active,
        stale_dropped: false,
        safe: safe,
    };
}

fn run_slot_case_cancel_queued_or_blocked(case_id: i64) -> SlotLifecycleState {
    var r = silly::Resolver<ReplayTag> {
    };
    init_replay_resolver(r, 5000);
    let now = silly_transport::monotonic_ms().count;
    let s1 = silly::resolver_submit_with(r, "a.example", 1001, now, 1, replay_mock_worker);
    let s2 = silly::resolver_submit_with(r, "b.example", 1002, now, 2, replay_mock_worker);
    let _ = qget<ReplayBarrier>();
    if case_id == 3 {
        let cancelled = silly::resolver_cancel(r, s2.ticket);
        assert(qput(ReplayRelease {
            id: 1,
        }));
        var ev = silly::ResolverEvent {
        };
        let got = wait_event(r, ev);
        let _, extra = qpoll<ReplayBarrier>();
        let spawned = r.spawned_workers;
        let active = r.active_count;
        let _ = silly::resolver_stop(r);
        let safe = if ACTIVE_FAULT == 6 {
            false
        } else {
            cancelled && got && ev.user_data == 1 && !extra
        };
        return SlotLifecycleState {
            workers_spawned: spawned,
            active_slots: active,
            stale_dropped: false,
            safe: safe,
        };
    }
    let _ = silly::resolver_cancel(r, s2.ticket);
    let c1 = silly::resolver_cancel(r, s1.ticket);
    let c1_again = silly::resolver_cancel(r, s1.ticket);
    assert(qput(ReplayRelease {
        id: 1,
    }));
    var ev = silly::ResolverEvent {
    };
    let got = wait_event(r, ev);
    let spawned = r.spawned_workers;
    let active = r.active_count;
    let _ = silly::resolver_stop(r);
    return SlotLifecycleState {
        workers_spawned: spawned,
        active_slots: active,
        stale_dropped: !got,
        safe: c1 && !c1_again,
    };
}

fn run_slot_case_reuse(case_id: i64) -> SlotLifecycleState {
    var r = silly::Resolver<ReplayTag> {
    };
    init_replay_resolver(r, 5000);
    let now = silly_transport::monotonic_ms().count;
    let s1 = silly::resolver_submit_with(r, "a.example", 1001, now, 1, replay_mock_worker);
    let _ = qget<ReplayBarrier>();
    let _ = silly::resolver_cancel(r, s1.ticket);
    let s3 = silly::resolver_submit_with(r, "c.example", 1003, now, 3, replay_mock_worker);
    let dup_cancel = silly::resolver_cancel(r, s1.ticket);
    assert(qput(ReplayRelease {
        id: 1,
    }));
    assert(qput(ReplayRelease {
        id: 2,
    }));
    var ev = silly::ResolverEvent {
    };
    let got = wait_event(r, ev);
    let spawned = r.spawned_workers;
    let active = r.active_count;
    let _ = silly::resolver_stop(r);
    if case_id == 5 {
        let ok = if ACTIVE_FAULT == 7 {
            false
        } else {
            got && ev.user_data == 3 && s3.ticket.generation > s1.ticket.generation
        };
        return SlotLifecycleState {
            workers_spawned: spawned,
            active_slots: active,
            stale_dropped: ok,
            safe: ok,
        };
    }
    let safe = if ACTIVE_FAULT == 8 {
        false
    } else {
        !dup_cancel && got && ev.user_data == 3
    };
    return SlotLifecycleState {
        workers_spawned: spawned,
        active_slots: active,
        stale_dropped: false,
        safe: safe,
    };
}

fn run_slot_case_expiry_and_stop(case_id: i64) -> SlotLifecycleState {
    var r = silly::Resolver<ReplayTag> {
    };
    init_replay_resolver(r, 50);
    let now = silly_transport::monotonic_ms().count;
    if case_id == 7 {
        let _ = silly::resolver_submit_with(r, "a.example", 1001, now, 1, replay_mock_worker);
        let _ = silly::resolver_submit_with(r, "b.example", 1002, now, 2, replay_mock_worker);
        let _ = qget<ReplayBarrier>();
        var ev1 = silly::ResolverEvent {
        };
        var ev2 = silly::ResolverEvent {
        };
        let got1 = silly::resolver_poll_with(r, now + 100, ev1, replay_mock_worker);
        let got2 = silly::resolver_poll_with(r, now + 100, ev2, replay_mock_worker);
        assert(qput(ReplayRelease {
            id: 1,
        }));
        let spawned = r.spawned_workers;
        let active = r.active_count;
        let _ = silly::resolver_stop(r);
        return SlotLifecycleState {
            workers_spawned: spawned,
            active_slots: active,
            stale_dropped: false,
            safe: got1 && got2 && ev1.status == silly::ResolverStatus.Timeout
                && ev2.status == silly::ResolverStatus.Timeout,
        };
    }
    let e1 = r.epoch;
    let _ = silly::resolver_stop(r);
    init_replay_resolver(r, 50);
    let e2 = r.epoch;
    let _ = silly::resolver_stop(r);
    return SlotLifecycleState {
        workers_spawned: 0,
        active_slots: 0,
        stale_dropped: e2 > e1,
        safe: e2 > e1,
    };
}

fn run_slot_case(case_id: i64) -> SlotLifecycleState {
    if case_id <= 2 {
        return run_slot_case_basic(case_id);
    }
    if case_id <= 4 {
        return run_slot_case_cancel_queued_or_blocked(case_id);
    }
    if case_id <= 6 {
        return run_slot_case_reuse(case_id);
    }
    return run_slot_case_expiry_and_stop(case_id);
}

fn run_policy_case(case_id: i64) -> PolicyState {
    var cfg = standalone::Config {
    };
    let yaml = if case_id == 0 {
        str(BASE_HOST_YAML_A, BASE_HOST_YAML_B)
    } else if case_id == 1 {
        str("num-name-resolution-threads: 8\n", BASE_HOST_YAML_A, BASE_HOST_YAML_B)
    } else if case_id == 2 {
        str("num-name-resolution-threads: 0\n", BASE_HOST_YAML_A, BASE_HOST_YAML_B)
    } else if case_id == 3 {
        str("num-name-resolution-threads: 65\n", BASE_HOST_YAML_A, BASE_HOST_YAML_B)
    } else if case_id == 4 {
        str("hosts:\n  \"127.0.0.1:8080\":\n    num-name-resolution-threads: 8\n",
            "    listen:\n", BASE_HOST_YAML_B)
    } else {
        str("num-name-resolution-threads: 64\n", BASE_HOST_YAML_A, BASE_HOST_YAML_B)
    };
    let res = standalone::parse_config("policy.yaml", yaml, cfg);
    var accepted = res.ok;
    if case_id == 2 && ACTIVE_FAULT == 9 {
        accepted = true;
    }
    if case_id == 3 && ACTIVE_FAULT == 10 {
        accepted = true;
    }
    return PolicyState {
        accepted: accepted,
        threads: if res.ok {
            cfg.name_resolution_threads
        } else {
            0
        },
        bounded: if res.ok {
            silly::valid_resolver_options(silly::ResolverOptions {
                max_threads: cfg.name_resolution_threads,
                ..
            })
        } else {
            true
        },
    };
}
