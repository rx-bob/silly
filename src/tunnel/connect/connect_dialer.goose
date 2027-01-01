namespace silly;

import src.transport.resolver.resolver;
import src.transport.resolver.resolver_host;
import src.transport.resolver.resolver_types;
import src.tunnel.connect.connect_acl;
import src.tunnel.connect.connect_addr;
import src.tunnel.connect.connect_dialer_types;
import src.tunnel.connect.connect_eyeballs;
import src.tunnel.connect.connect_types;

fn connect_dial_fd(ep: silly_transport::Endpoint, status: ConnectDialStatus&) -> silly_transport::Descriptor {
    var ip_buf: u8[..46] = [];
    if !format_connect_endpoint_ip(ep, ip_buf) {
        status = ConnectDialStatus.Failed;
        return silly_transport::Descriptor {
        };
    }
    let res = silly_transport::connect(ip_buf[..], ep.port);
    if !res.ok {
        status = ConnectDialStatus.Failed;
        return silly_transport::Descriptor {
        };
    }
    status = if res.in_progress {
        ConnectDialStatus.InProgress
    } else {
        ConnectDialStatus.Connected
    };
    return res.descriptor;
}

fn connect_finish_fd(fd: silly_transport::Descriptor, status: ConnectDialStatus&, sys_err: i32&) -> bool {
    let err = silly_transport::get_socket_error(fd);
    if err == 0 {
        status = ConnectDialStatus.Connected;
        sys_err = 0;
        return true;
    }
    status = ConnectDialStatus.Failed;
    sys_err = err;
    return false;
}

fn connect_close_fd(fd: silly_transport::Descriptor) {
    silly_transport::close(fd);
}

fn connect_owner_equal(a: ConnectOwnerKey, b: ConnectOwnerKey) -> bool {
    return a.is_h2 == b.is_h2 && a.owner_slot == b.owner_slot
        && a.conn_gen == b.conn_gen && a.req_gen == b.req_gen;
}

fn connect_dialer_bind(
    dialer: ConnectDialer&,
    slots: ConnectDialSlot[:],
    resolver_slice: AsyncResolver[:],
    poll_base: i64,
    poll_cap: i64,
) {
    dialer.slots = slots;
    dialer.resolver = resolver_slice;
    dialer.poll_base = poll_base;
    dialer.poll_cap = poll_cap;
    dialer.active_count = 0;
}

fn connect_dialer_ensure_resolver(dialer: ConnectDialer&, max_threads: i64) -> bool {
    if dialer.resolver.len <= 0 {
        return false;
    }
    if dialer.resolver[0].active {
        return true;
    }
    let max_pending = min(dialer.slots.len, RESOLVER_PENDING_MAX);
    if max_pending <= 0 {
        return false;
    }
    let threads = if max_threads > 0 {
        max_threads
    } else {
        if dialer.max_resolver_threads > 0 {
            dialer.max_resolver_threads
        } else {
            2
        }
    };
    let res = resolver_init(
        dialer.resolver[0],
        ResolverOptions {
            worker_threads: threads,
            max_pending: max_pending,
            ..
        },
    );
    return res.ok;
}

fn connect_dialer_reset_slot(slot: ConnectDialSlot&) {
    slot.active = false;
    slot.generation = 0;
    slot.owner = ConnectOwnerKey {
    };
    slot.phase = ConnectDialPhase.Free;
    slot.resolver_ticket = ResolverTicket {
    };
    slot.rules = EMPTY_CONNECT_ACL_RULES;
    slot.eyeballs = ConnectEyeballsState {
    };
    slot.outcome = ConnectOutcome {
    };
    slot.poll_idx_0 = -1;
    slot.poll_idx_1 = -1;
    slot.ready_to_resume = false;
}

fn connect_dialer_alloc_slot(dialer: ConnectDialer&) -> i64 {
    for i in dialer.slots.len {
        if !dialer.slots[i].active {
            connect_dialer_reset_slot(dialer.slots[i]);
            dialer.slots[i].active = true;
            dialer.slots[i].generation = dialer.next_generation;
            dialer.next_generation = dialer.next_generation + 1;
            dialer.active_count = dialer.active_count + 1;
            return i;
        }
    }
    return -1;
}

fn connect_dialer_release_slot(dialer: ConnectDialer&, idx: i64) {
    if idx < 0 || idx >= dialer.slots.len || !dialer.slots[idx].active {
        return;
    }
    connect_dialer_reset_slot(dialer.slots[idx]);
    if dialer.active_count > 0 {
        dialer.active_count = dialer.active_count - 1;
    }
}

fn connect_make_config(policy: ConnectPolicy) -> ConnectEyeballsConfig {
    return ConnectEyeballsConfig {
        name_resolution_delay_ms: policy.name_resolution_delay_ms,
        connection_attempt_delay_ms: policy.connection_attempt_delay_ms,
        connect_timeout_ms: policy.connect_timeout_ms,
    };
}

fn connect_fail_result(kind: ConnectFailureKind) -> ConnectStartResult {
    return ConnectStartResult {
        outcome: ConnectOutcome {
            ok: false,
            failure: kind,
            ..
        },
        ..
    };
}

fn connect_start_numeric(
    dialer: ConnectDialer&,
    slot_idx: i64,
    ep: silly_transport::Endpoint,
    policy: ConnectPolicy,
    now_ms: i64,
) -> ConnectStartResult {
    var raw: silly_transport::Endpoint[..CONNECT_CANDIDATES_MAX] = [ep];
    var filtered: silly_transport::Endpoint[..CONNECT_CANDIDATES_MAX] = [];
    filter_connect_endpoints(raw[..], policy.rules, filtered);
    if filtered.len == 0 {
        let kind = if connect_endpoint_unspecified(canonicalize_connect_endpoint(ep)) {
            ConnectFailureKind.UnspecifiedAddress
        } else {
            ConnectFailureKind.AclDenied
        };
        connect_dialer_release_slot(dialer, slot_idx);
        return connect_fail_result(kind);
    }
    let slot .= dialer.slots[slot_idx];
    slot.phase = ConnectDialPhase.Dialing;
    eyeballs_deliver_candidates(slot.eyeballs, filtered[..], now_ms);
    eyeballs_step<connect_dial_fd, connect_finish_fd, connect_close_fd>(slot.eyeballs, 0, 0, now_ms);
    if slot.eyeballs.phase == ConnectEyeballsPhase.Connected {
        let win_fd = slot.eyeballs.winning_fd;
        slot.eyeballs.winning_fd = silly_transport::Descriptor {
        };
        connect_dialer_release_slot(dialer, slot_idx);
        return ConnectStartResult {
            outcome: ConnectOutcome {
                ok: true,
                ..
            },
            winning_fd: win_fd,
            ..
        };
    }
    if slot.eyeballs.phase == ConnectEyeballsPhase.Failed {
        let fail_out = slot.eyeballs.outcome;
        connect_dialer_release_slot(dialer, slot_idx);
        return ConnectStartResult {
            outcome: fail_out,
            ..
        };
    }
    return ConnectStartResult {
        parked: true,
        slot_index: slot_idx,
        generation: slot.generation,
        ..
    };
}

fn connect_dialer_start(
    dialer: ConnectDialer&,
    owner: ConnectOwnerKey,
    authority: const u8[:],
    policy: ConnectPolicy,
    now_ms: i64,
) -> ConnectStartResult {
    let auth = parse_resolver_authority(authority);
    if !auth.ok {
        return connect_fail_result(ConnectFailureKind.InvalidAuthority);
    }
    var num_ep = silly_transport::Endpoint {
    };
    let kind = classify_resolver_host(auth.host[..], auth.port, num_ep);
    if kind == HostClassify.Invalid {
        return connect_fail_result(ConnectFailureKind.InvalidAuthority);
    }
    let slot_idx = connect_dialer_alloc_slot(dialer);
    if slot_idx < 0 {
        return connect_fail_result(ConnectFailureKind.CapacityExceeded);
    }
    let slot .= dialer.slots[slot_idx];
    slot.owner = owner;
    slot.rules = policy.rules;
    slot.eyeballs.config = connect_make_config(policy);
    eyeballs_init_connect_deadline(slot.eyeballs, now_ms);
    if kind == HostClassify.Numeric {
        return connect_start_numeric(dialer, slot_idx, num_ep, policy, now_ms);
    }
    if !connect_dialer_ensure_resolver(dialer, policy.resolver_max_threads) {
        connect_dialer_release_slot(dialer, slot_idx);
        return connect_fail_result(ConnectFailureKind.DnsFailed);
    }
    let sub = resolver_submit(dialer.resolver[0], auth.host[..], auth.port, slot_idx);
    if !sub.ok {
        connect_dialer_release_slot(dialer, slot_idx);
        return connect_fail_result(ConnectFailureKind.CapacityExceeded);
    }
    slot.phase = ConnectDialPhase.Resolving;
    slot.resolver_ticket = sub.ticket;
    eyeballs_begin_resolution_delay(slot.eyeballs, now_ms);
    return ConnectStartResult {
        parked: true,
        slot_index: slot_idx,
        generation: slot.generation,
        ..
    };
}

fn connect_dialer_prepare_poll(
    dialer: ConnectDialer&,
    fds: silly_transport::Descriptor[:],
    interests: i32[:],
) {
    if dialer.poll_cap <= 0 || dialer.poll_base < 0 {
        return;
    }
    if dialer.resolver.len > 0 && dialer.resolver[0].active {
        if dialer.poll_base < fds.len {
            fds[dialer.poll_base] = dialer.resolver[0].wake_reader;
            interests[dialer.poll_base] = silly_transport::INTEREST_READ;
        }
    }
    var cursor = dialer.poll_base + 1;
    let limit = min(dialer.poll_base + dialer.poll_cap, fds.len);
    for i in dialer.slots.len {
        let slot .= dialer.slots[i];
        slot.poll_idx_0 = -1;
        slot.poll_idx_1 = -1;
        if !slot.active || slot.phase != ConnectDialPhase.Dialing {
            continue;
        }
        if slot.eyeballs.attempt_0.active && cursor < limit {
            fds[cursor] = slot.eyeballs.attempt_0.fd;
            interests[cursor] = silly_transport::INTEREST_WRITE;
            slot.poll_idx_0 = cursor;
            cursor = cursor + 1;
        }
        if slot.eyeballs.attempt_1.active && cursor < limit {
            fds[cursor] = slot.eyeballs.attempt_1.fd;
            interests[cursor] = silly_transport::INTEREST_WRITE;
            slot.poll_idx_1 = cursor;
            cursor = cursor + 1;
        }
    }
}

fn connect_handle_resolve_event(dialer: ConnectDialer&, ev: ResolverEvent, now_ms: i64) {
    let idx = ev.user_data;
    if idx < 0 || idx >= dialer.slots.len {
        return;
    }
    let slot .= dialer.slots[idx];
    if !slot.active || slot.phase != ConnectDialPhase.Resolving {
        return;
    }
    if slot.resolver_ticket.slot != ev.ticket.slot
        || slot.resolver_ticket.generation != ev.ticket.generation {
            return;
    }
    if ev.status != ResolverStatus.Ok || ev.endpoints.len == 0 {
        slot.phase = ConnectDialPhase.ReadyFailed;
        slot.outcome = ConnectOutcome {
            ok: false,
            failure: ConnectFailureKind.DnsFailed,
            system_error: ev.system_error,
        };
        slot.ready_to_resume = true;
        return;
    }
    var filtered: silly_transport::Endpoint[..CONNECT_CANDIDATES_MAX] = [];
    filter_connect_endpoints(ev.endpoints[..], slot.rules, filtered);
    if filtered.len == 0 {
        slot.phase = ConnectDialPhase.ReadyFailed;
        slot.outcome = ConnectOutcome {
            ok: false,
            failure: ConnectFailureKind.AclDenied,
            ..
        };
        slot.ready_to_resume = true;
        return;
    }
    slot.phase = ConnectDialPhase.Dialing;
    eyeballs_deliver_candidates(slot.eyeballs, filtered[..], now_ms);
}

fn connect_dialer_step(dialer: ConnectDialer&, events: const i32[:], now_ms: i64) {
    if dialer.resolver.len > 0 && dialer.resolver[0].active {
        var ev = ResolverEvent {
        };
        while resolver_poll(dialer.resolver[0], now_ms, ev) {
            connect_handle_resolve_event(dialer, ev, now_ms);
        }
    }
    for i in dialer.slots.len {
        let slot .= dialer.slots[i];
        if !slot.active {
            continue;
        }
        if slot.phase == ConnectDialPhase.Resolving {
            if slot.eyeballs.connect_deadline_ms > 0 && now_ms >= slot.eyeballs.connect_deadline_ms {
                let _ = resolver_cancel(dialer.resolver[0], slot.resolver_ticket);
                slot.phase = ConnectDialPhase.ReadyFailed;
                slot.outcome = ConnectOutcome {
                    ok: false,
                    failure: ConnectFailureKind.DnsTimeout,
                    ..
                };
                slot.ready_to_resume = true;
            }
            continue;
        }
        if slot.phase != ConnectDialPhase.Dialing {
            continue;
        }
        let ev0 = if slot.poll_idx_0 >= 0 && slot.poll_idx_0 < events.len {
            events[slot.poll_idx_0]
        } else {
            0
        };
        let ev1 = if slot.poll_idx_1 >= 0 && slot.poll_idx_1 < events.len {
            events[slot.poll_idx_1]
        } else {
            0
        };
        eyeballs_step<connect_dial_fd, connect_finish_fd, connect_close_fd>(slot.eyeballs, ev0, ev1, now_ms);
        if slot.eyeballs.phase == ConnectEyeballsPhase.Connected {
            slot.phase = ConnectDialPhase.ReadyConnected;
            slot.outcome = ConnectOutcome {
                ok: true,
                ..
            };
            slot.ready_to_resume = true;
        } else if slot.eyeballs.phase == ConnectEyeballsPhase.Failed {
            slot.phase = ConnectDialPhase.ReadyFailed;
            slot.outcome = slot.eyeballs.outcome;
            slot.ready_to_resume = true;
        }
    }
}

fn connect_dialer_find_owner(dialer: ConnectDialer&, owner: ConnectOwnerKey) -> i64 {
    for i in dialer.slots.len {
        if dialer.slots[i].active && connect_owner_equal(dialer.slots[i].owner, owner) {
            return i;
        }
    }
    return -1;
}

fn connect_dialer_slot_ready(dialer: ConnectDialer&, slot_index: i64) -> bool {
    if slot_index < 0 || slot_index >= dialer.slots.len {
        return false;
    }
    return dialer.slots[slot_index].active && dialer.slots[slot_index].ready_to_resume;
}

fn connect_dialer_take_result(
    dialer: ConnectDialer&,
    slot_index: i64,
    outcome: ConnectOutcome&,
    winning_fd: silly_transport::Descriptor&,
) -> bool {
    if !connect_dialer_slot_ready(dialer, slot_index) {
        return false;
    }
    let slot .= dialer.slots[slot_index];
    outcome = slot.outcome;
    winning_fd = slot.eyeballs.winning_fd;
    slot.eyeballs.winning_fd = silly_transport::Descriptor {
    };
    connect_dialer_release_slot(dialer, slot_index);
    return true;
}

fn connect_dialer_cancel_slot(dialer: ConnectDialer&, idx: i64) {
    if idx < 0 || idx >= dialer.slots.len || !dialer.slots[idx].active {
        return;
    }
    let slot .= dialer.slots[idx];
    if slot.phase == ConnectDialPhase.Resolving && dialer.resolver.len > 0 && dialer.resolver[0].active {
        let _ = resolver_cancel(dialer.resolver[0], slot.resolver_ticket);
    }
    eyeballs_cancel<connect_close_fd>(slot.eyeballs);
    connect_dialer_release_slot(dialer, idx);
}

fn connect_dialer_cancel_owner(dialer: ConnectDialer&, owner: ConnectOwnerKey) {
    let idx = connect_dialer_find_owner(dialer, owner);
    if idx >= 0 {
        connect_dialer_cancel_slot(dialer, idx);
    }
}

fn connect_dialer_cancel_all(dialer: ConnectDialer&) {
    for i in dialer.slots.len {
        if dialer.slots[i].active {
            connect_dialer_cancel_slot(dialer, i);
        }
    }
}

fn connect_dialer_wait_ms(dialer: ConnectDialer&, now_ms: i64) -> i64 {
    var best: i64 = -1;
    for i in dialer.slots.len {
        let slot .= dialer.slots[i];
        if !slot.active {
            continue;
        }
        var d: i64 = -1;
        if slot.phase == ConnectDialPhase.Resolving {
            d = slot.eyeballs.connect_deadline_ms;
        } else if slot.phase == ConnectDialPhase.Dialing {
            d = eyeballs_next_deadline_ms(slot.eyeballs);
        }
        if d > 0 {
            let rem = max(0, d - now_ms);
            if best < 0 || rem < best {
                best = rem;
            }
        }
    }
    return best;
}

fn connect_dialer_shutdown(dialer: ConnectDialer&) {
    connect_dialer_cancel_all(dialer);
    if dialer.resolver.len > 0 && dialer.resolver[0].active {
        let _ = resolver_stop(dialer.resolver[0]);
    }
}
