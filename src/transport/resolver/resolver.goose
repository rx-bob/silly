namespace silly;

import std;

import src.transport.listen_endpoints;
import src.transport.resolver.resolver_host;
import src.transport.resolver.resolver_queue;
import src.transport.resolver.resolver_types;
import src.transport.resolver.resolver_worker;
import src.transport.transport;

fn drain_resolver_queues<Tag>() {
    while true {
        let _, present = qpoll<ResolverTask<Tag>>();
        if !present {
            break;
        }
    }
    while true {
        let _, present = qpoll<ResolverCompletion<Tag>>();
        if !present {
            break;
        }
    }
}

fn resolver_setup_wake<Tag>(r: Resolver<Tag>&, external_wake_fd: i32) -> ResolverInitResult {
    if external_wake_fd >= 0 {
        r.wake_owned = false;
        r.wake_reader = silly_transport::Descriptor {
            fd: -1,
        };
        r.wake_writer = silly_transport::Descriptor {
            fd: external_wake_fd,
        };
        return ResolverInitResult {
            ok: true,
            ..
        };
    }
    let pair = silly_transport::wake_pair();
    if pair.status != silly_transport::IoStatus.Ready {
        let _, held = qpoll<ResolverLease<Tag>>();
        assert(held);
        return ResolverInitResult {
            ok: false,
            error: ResolverInitError.WakePairFailed,
            system_error: pair.error,
        };
    }
    r.wake_owned = true;
    r.wake_reader = pair.reader;
    r.wake_writer = pair.writer;
    return ResolverInitResult {
        ok: true,
        ..
    };
}

fn resolver_init<Tag>(r: Resolver<Tag>&, options: ResolverOptions) -> ResolverInitResult {
    if !valid_resolver_options(options) {
        return ResolverInitResult {
            ok: false,
            error: ResolverInitError.InvalidOptions,
            ..
        };
    }
    if r.active {
        return ResolverInitResult {
            ok: false,
            error: ResolverInitError.AlreadyActive,
            ..
        };
    }
    qlimit<ResolverLease<Tag>>(1);
    if !qput(ResolverLease<Tag> {
    }) {
        return ResolverInitResult {
            ok: false,
            error: ResolverInitError.AlreadyActive,
            ..
        };
    }
    qlimit<ResolverEpoch<Tag>>(1);
    let prev, has_prev = qpoll<ResolverEpoch<Tag>>();
    let epoch: u64 = if has_prev {
        prev.next_epoch
    } else {
        1
    };
    assert(qput(ResolverEpoch<Tag> {
        next_epoch: epoch + 1,
    }));
    qlimit<ResolverTask<Tag>>(options.max_threads * 2);
    qlimit<ResolverCompletion<Tag>>(options.max_threads * 2);
    drain_resolver_queues<Tag>();
    let wake_res = resolver_setup_wake(r, options.external_wake_fd);
    if !wake_res.ok {
        return wake_res;
    }
    r.active = true;
    r.epoch = epoch;
    r.options = options;
    r.worker_in_flight = 0;
    r.spawned_workers = 0;
    resolver_reset_slots(r, options.max_pending as i32);
    return ResolverInitResult {
        ok: true,
        ..
    };
}

fn resolver_dispatch_available<Tag, Worker>(r: Resolver<Tag>&, now_ms: i64) {
    let max_threads = r.options.max_threads as i32;
    while r.worker_in_flight < max_threads && r.queued_count > 0 {
        let slot_id = resolver_next_dispatchable_slot(r, now_ms);
        if slot_id < 0 {
            break;
        }
        if r.spawned_workers < max_threads && r.worker_in_flight >= r.spawned_workers {
            r.worker_threads[r.spawned_workers] = thread_spawn(Worker, ResolverWorkerStart {
                epoch: r.epoch,
                wake_writer_fd: r.wake_writer.fd,
            });
            r.spawned_workers += 1;
        }
        resolver_mark_dispatched(r, slot_id);
        r.worker_in_flight += 1;
        assert(qput(ResolverTask<Tag> {
            stop: false,
            epoch: r.epoch,
            slot_id: slot_id,
            generation: r.slots[slot_id].generation,
            port: r.slots[slot_id].port,
            deadline_ms: r.slots[slot_id].deadline_ms,
            host: r.slots[slot_id].host,
        }));
    }
}

fn resolver_submit_with<Tag, Worker>(r: Resolver<Tag>&, host: const u8[:], port: i32,
    now_ms: i64, user_data: i64 = 0) -> ResolverSubmitResult {
        if !r.active {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Rejected,
                status: ResolverStatus.NotActive,
                ..
            };
        }
        if port < 1 || port > 65535 {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Rejected,
                status: ResolverStatus.InvalidPort,
                ..
            };
        }
        var ep = silly_transport::Endpoint {
        };
        let kind = classify_resolver_host(host, port, ep);
        if kind == HostClassify.Numeric {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Immediate,
                status: ResolverStatus.Ok,
                endpoint: ep,
                ..
            };
        }
        if kind == HostClassify.Invalid {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Rejected,
                status: ResolverStatus.InvalidHost,
                ..
            };
        }
        if r.active_count >= r.slot_count {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Rejected,
                status: ResolverStatus.QueueFull,
                ..
            };
        }
        let deadline_ms = saturating_deadline_ms(now_ms, r.options.timeout_ms);
        let slot_id = resolver_alloc_slot(r, host, port, deadline_ms, user_data);
        let ticket = ResolverTicket {
            epoch: r.epoch,
            slot_id: slot_id,
            generation: r.slots[slot_id].generation,
        };
        resolver_dispatch_available(r, now_ms, Worker);
        return ResolverSubmitResult {
            kind: ResolverSubmitKind.Pending,
            status: ResolverStatus.Ok,
            ticket: ticket,
            ..
        };
    }

fn resolver_submit_authority_with<Tag, Worker>(r: Resolver<Tag>&, authority: const u8[:],
    now_ms: i64, user_data: i64 = 0) -> ResolverSubmitResult {
        if !r.active {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Rejected,
                status: ResolverStatus.NotActive,
                ..
            };
        }
        let auth = parse_resolver_authority(authority);
        if !auth.ok {
            return ResolverSubmitResult {
                kind: ResolverSubmitKind.Rejected,
                status: auth.status,
                ..
            };
        }
        return resolver_submit_with(r, auth.host[..], auth.port, now_ms, user_data, Worker);
    }

fn resolver_cancel<Tag>(r: Resolver<Tag>&, ticket: ResolverTicket) -> bool {
    if !resolver_ticket_matches(r, ticket) {
        return false;
    }
    resolver_release_slot(r, ticket.slot_id);
    return true;
}

fn resolver_poll_with<Tag, Worker>(r: Resolver<Tag>&, now_ms: i64, out: ResolverEvent&) -> bool {
    if !r.active {
        return false;
    }
    if r.wake_owned && r.wake_reader.fd >= 0 {
        let _ = silly_transport::drain_wake(r.wake_reader);
    }
    while true {
        let comp, present = qpoll<ResolverCompletion<Tag>>();
        if !present {
            break;
        }
        if comp.epoch == r.epoch && r.worker_in_flight > 0 {
            r.worker_in_flight -= 1;
        }
        resolver_dispatch_available(r, now_ms, Worker);
        let ticket = ResolverTicket {
            epoch: comp.epoch,
            slot_id: comp.slot_id,
            generation: comp.generation,
        };
        if resolver_ticket_matches(r, ticket) {
            let user_data = r.slots[comp.slot_id].user_data;
            resolver_release_slot(r, comp.slot_id);
            out = ResolverEvent {
                ticket: ticket,
                user_data: user_data,
                status: comp.status,
                resolver_error: comp.resolver_error,
                system_error: comp.system_error,
                endpoints: comp.endpoints,
                truncated: comp.truncated,
            };
            return true;
        }
    }
    resolver_dispatch_available(r, now_ms, Worker);
    for i in r.slot_count {
        if r.slots[i].state != ResolverSlotState.Free && now_ms >= r.slots[i].deadline_ms {
            let ticket = ResolverTicket {
                epoch: r.epoch,
                slot_id: i as i32,
                generation: r.slots[i].generation,
            };
            let user_data = r.slots[i].user_data;
            resolver_release_slot(r, i as i32);
            out = ResolverEvent {
                ticket: ticket,
                user_data: user_data,
                status: ResolverStatus.Timeout,
                ..
            };
            return true;
        }
    }
    return false;
}

fn resolver_next_deadline_ms<Tag>(r: Resolver<Tag>&) -> i64 {
    if !r.active || r.active_count == 0 {
        return -1;
    }
    var best: i64 = -1;
    for i in r.slot_count {
        if r.slots[i].state != ResolverSlotState.Free {
            if best < 0 || r.slots[i].deadline_ms < best {
                best = r.slots[i].deadline_ms;
            }
        }
    }
    return best;
}

fn resolver_wake_descriptor<Tag>(r: Resolver<Tag>&) -> silly_transport::Descriptor {
    return r.wake_reader;
}

fn resolver_stop<Tag>(r: Resolver<Tag>&) -> bool {
    if !r.active {
        return false;
    }
    while true {
        let _, present = qpoll<ResolverTask<Tag>>();
        if !present {
            break;
        }
    }
    for i in r.spawned_workers {
        assert(qput(ResolverTask<Tag> {
            stop: true,
            epoch: r.epoch,
            ..
        }));
    }
    for i in r.spawned_workers {
        thread_wait(r.worker_threads[i]);
        r.worker_threads[i] = 0;
    }
    drain_resolver_queues<Tag>();
    if r.wake_owned {
        let _ = silly_transport::close(r.wake_reader);
        let _ = silly_transport::close(r.wake_writer);
    }
    r.wake_owned = false;
    r.wake_reader.fd = -1;
    r.wake_writer.fd = -1;
    r.spawned_workers = 0;
    r.worker_in_flight = 0;
    r.active = false;
    resolver_reset_slots(r, 0);
    let _, held = qpoll<ResolverLease<Tag>>();
    assert(held);
    return true;
}

fn resolver_submit(r: AsyncResolver&, host: const u8[:], port: i32,
    now_ms: i64, user_data: i64 = 0) -> ResolverSubmitResult {
        return resolver_submit_with(r, host, port, now_ms, user_data, default_resolver_worker);
    }

fn resolver_submit_authority(r: AsyncResolver&, authority: const u8[:],
    now_ms: i64, user_data: i64 = 0) -> ResolverSubmitResult {
        return resolver_submit_authority_with(r, authority, now_ms, user_data, default_resolver_worker);
    }

fn resolver_poll(r: AsyncResolver&, now_ms: i64, out: ResolverEvent&) -> bool {
    return resolver_poll_with(r, now_ms, out, default_resolver_worker);
}
