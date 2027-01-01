import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import silly.src.transport.listen_endpoints;
import silly.src.transport.transport;

struct MockTagA {
}

struct MockTagB {
}

struct MockBarrierToken {
    id: i64 = 0,
}

struct MockReleaseToken {
    id: i64 = 0,
}

struct MockResolveNotice {
    port: i32 = 0,
}

fn mock_endpoint(octet: u8, port: i32) -> silly::ResolveOutput {
    var out = silly::ResolveOutput {
    };
    var ep = silly_transport::Endpoint {
        family: 4,
        port: port,
        ..
    };
    ep.address[0] = 127;
    ep.address[3] = octet;
    out.endpoints.push(ep);
    return out;
}

fn mock_resolve_barrier(host: const u8[:], port: i32) -> silly::ResolveOutput {
    assert(qput(MockBarrierToken {
        id: port,
    }));
    let _ = qget<MockReleaseToken>();
    return mock_endpoint(1, port);
}

thread_fn mock_worker_a(start: silly::ResolverWorkerStart) {
    silly::resolver_worker_loop<MockTagA>(start, mock_resolve_barrier);
}

fn mock_resolve_fast(host: const u8[:], port: i32) -> silly::ResolveOutput {
    assert(qput(MockResolveNotice {
        port: port,
    }));
    return mock_endpoint(2, port);
}

thread_fn mock_worker_b(start: silly::ResolverWorkerStart) {
    silly::resolver_worker_loop<MockTagB>(start, mock_resolve_fast);
}

fn wait_for_event<Tag, Worker>(r: silly::Resolver<Tag>&, ev: silly::ResolverEvent&) -> bool {
    let wake = silly::resolver_wake_descriptor(r);
    let fds: i32[1] = [wake.fd];
    let interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    for step in 50 {
        let now = silly_transport::monotonic_ms();
        if silly::resolver_poll_with(r, now.count, ev, Worker) {
            return true;
        }
        let _ = silly_transport::poll(fds, interests, events, 50);
    }
    return false;
}

fn test_numeric_and_localhost() {
    var r = silly::AsyncResolver {
    };
    let init = silly::resolver_init(r, silly::ResolverOptions {
        max_threads: 2,
        max_pending: 4,
        timeout_ms: 5000,
        ..
    });
    assert(init.ok);
    assert(r.spawned_workers == 0);

    let now = silly_transport::monotonic_ms().count;
    let num = silly::resolver_submit_authority(r, "127.0.0.1:443", now, 11);
    assert(num.kind == silly::ResolverSubmitKind.Immediate);
    assert(num.endpoint.family == 4);
    assert(num.endpoint.port == 443);
    assert(r.spawned_workers == 0);

    let sub = silly::resolver_submit(r, "localhost", 8080, now, 22);
    assert(sub.kind == silly::ResolverSubmitKind.Pending);
    assert(r.spawned_workers == 1);

    var ev = silly::ResolverEvent {
    };
    assert(wait_for_event(r, ev, silly::default_resolver_worker));
    assert(ev.status == silly::ResolverStatus.Ok);
    assert(ev.user_data == 22);
    assert(ev.endpoints.len >= 1);
    assert(silly::resolver_stop(r));
}

fn verify_cancelled_and_reused_completions(r: silly::Resolver<MockTagA>&) {
    assert(qput(MockReleaseToken {
        id: 1,
    }));
    assert(qput(MockReleaseToken {
        id: 2,
    }));
    assert(qput(MockReleaseToken {
        id: 3,
    }));

    var got_s2 = false;
    var got_s5 = false;
    var ev = silly::ResolverEvent {
    };
    for step in 2 {
        assert(wait_for_event(r, ev, mock_worker_a));
        assert(ev.user_data != 1);
        assert(ev.user_data != 3);
        if ev.user_data == 2 {
            got_s2 = true;
        }
        if ev.user_data == 5 {
            got_s5 = true;
        }
    }
    assert(got_s2);
    assert(got_s5);
}

fn test_parallel_backpressure_and_cancel() {
    qlimit<MockBarrierToken>(8);
    qlimit<MockReleaseToken>(8);

    var r = silly::Resolver<MockTagA> {
    };
    let init = silly::resolver_init(r, silly::ResolverOptions {
        max_threads: 2,
        max_pending: 3,
        timeout_ms: 5000,
        ..
    });
    assert(init.ok);

    let now = silly_transport::monotonic_ms().count;
    let s1 = silly::resolver_submit_with(r, "one.example", 1001, now, 1, mock_worker_a);
    let s2 = silly::resolver_submit_with(r, "two.example", 1002, now, 2, mock_worker_a);
    let s3 = silly::resolver_submit_with(r, "three.example", 1003, now, 3, mock_worker_a);
    assert(s1.kind == silly::ResolverSubmitKind.Pending);
    assert(s2.kind == silly::ResolverSubmitKind.Pending);
    assert(s3.kind == silly::ResolverSubmitKind.Pending);
    assert(r.spawned_workers == 2);
    assert(r.worker_in_flight == 2);
    assert(r.queued_count == 1);

    let s4 = silly::resolver_submit_with(r, "four.example", 1004, now, 4, mock_worker_a);
    assert(s4.kind == silly::ResolverSubmitKind.Rejected);
    assert(s4.status == silly::ResolverStatus.QueueFull);

    let num = silly::resolver_submit_with(r, "::ffff:127.0.0.1", 443, now, 99, mock_worker_a);
    assert(num.kind == silly::ResolverSubmitKind.Immediate);
    assert(num.endpoint.family == 4);

    let _ = qget<MockBarrierToken>();
    let _ = qget<MockBarrierToken>();

    assert(silly::resolver_cancel(r, s3.ticket));
    assert(r.queued_count == 0);
    assert(!silly::resolver_cancel(r, s3.ticket));

    assert(silly::resolver_cancel(r, s1.ticket));
    assert(!silly::resolver_cancel(r, s1.ticket));

    let s5 = silly::resolver_submit_with(r, "five.example", 1005, now, 5, mock_worker_a);
    assert(s5.kind == silly::ResolverSubmitKind.Pending);
    assert(s5.ticket.slot_id == s1.ticket.slot_id);
    assert(s5.ticket.generation > s1.ticket.generation);

    verify_cancelled_and_reused_completions(r);
    assert(silly::resolver_stop(r));
}

fn test_multi_instance_and_epoch_reuse() {
    qlimit<MockResolveNotice>(8);
    var ra = silly::Resolver<MockTagA> {
    };
    var ra_dup = silly::Resolver<MockTagA> {
    };
    var rb = silly::Resolver<MockTagB> {
    };
    assert(silly::resolver_init(ra, silly::ResolverOptions {
        max_threads: 1,
        max_pending: 2,
        timeout_ms: 5000,
        ..
    }).ok);
    let dup = silly::resolver_init(ra_dup, silly::ResolverOptions {
        max_threads: 1,
        max_pending: 2,
        timeout_ms: 5000,
        ..
    });
    assert(!dup.ok);
    assert(dup.error == silly::ResolverInitError.AlreadyActive);
    assert(silly::resolver_init(rb, silly::ResolverOptions {
        max_threads: 1,
        max_pending: 2,
        timeout_ms: 5000,
        ..
    }).ok);

    let now = silly_transport::monotonic_ms().count;
    let sb = silly::resolver_submit_with(rb, "b.example", 2001, now, 77, mock_worker_b);
    assert(sb.kind == silly::ResolverSubmitKind.Pending);
    var ev = silly::ResolverEvent {
    };
    assert(wait_for_event(rb, ev, mock_worker_b));
    assert(ev.user_data == 77);
    let notice = qget<MockResolveNotice>();
    assert(notice.port == 2001);

    let epoch1 = ra.epoch;
    assert(silly::resolver_stop(ra));
    assert(silly::resolver_stop(rb));

    assert(silly::resolver_init(ra, silly::ResolverOptions {
        max_threads: 1,
        max_pending: 2,
        timeout_ms: 50,
        ..
    }).ok);
    assert(ra.epoch == epoch1 + 1);
    assert(silly::resolver_stop(ra));
}

fn main() {
    test_numeric_and_localhost();
    test_parallel_backpressure_and_cancel();
    test_multi_instance_and_epoch_reuse();
}
