namespace silly;

import src.transport.listen_endpoints;
import src.tunnel.connect.connect_types;

enum ConnectEyeballsPhase {
    WaitingResolution,
    ResolutionDelay,
    Racing,
    Connected,
    Failed,
}

enum ConnectDialStatus {
    Ready,
    Pending,
    Error,
}

struct ConnectEyeballsAttempt {
    fd: i32 = -1,
    endpoint: silly_transport::Endpoint = silly_transport::Endpoint {
    },
    active: bool = false,
    candidate_index: i64 = -1,
}

struct ConnectEyeballsState {
    candidates: silly_transport::Endpoint[16] = [silly_transport::Endpoint {
    }; 16],
    candidate_count: i64 = 0,
    next_index: i64 = 0,
    phase: ConnectEyeballsPhase = ConnectEyeballsPhase.WaitingResolution,
    config: ConnectEyeballsConfig = ConnectEyeballsConfig {
    },
    resolution_delay_deadline_ms: i64 = -1,
    attempt_delay_deadline_ms: i64 = -1,
    connect_deadline_ms: i64 = -1,
    attempt_0: ConnectEyeballsAttempt = ConnectEyeballsAttempt {
    },
    attempt_1: ConnectEyeballsAttempt = ConnectEyeballsAttempt {
    },
    winning_fd: i32 = -1,
    winning_endpoint: silly_transport::Endpoint = silly_transport::Endpoint {
    },
    failure_kind: ConnectFailureKind = ConnectFailureKind.None,
    last_system_error: i32 = 0,
}

fn eyeballs_endpoint_equal(a: silly_transport::Endpoint, b: silly_transport::Endpoint) -> bool {
    if a.family != b.family || a.port != b.port || a.scope != b.scope {
        return false;
    }
    let addr_len: i64 = if a.family == 4 {
        4
    } else {
        16
    };
    var i: i64 = 0;
    while i < addr_len {
        if a.address[i] != b.address[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn eyeballs_contains_endpoint(
    list: silly_transport::Endpoint[16]&,
    count: i64,
    ep: silly_transport::Endpoint,
) -> bool {
    var i: i64 = 0;
    while i < count {
        if eyeballs_endpoint_equal(list[i], ep) {
            return true;
        }
        i += 1;
    }
    return false;
}

fn eyeballs_interleave_candidates(
    approved: const silly_transport::Endpoint[:],
    out: silly_transport::Endpoint[16]&,
) -> i64 {
    var pref: silly_transport::Endpoint[16] = [silly_transport::Endpoint {
    }; 16];
    var alt: silly_transport::Endpoint[16] = [silly_transport::Endpoint {
    }; 16];
    var pref_count: i64 = 0;
    var alt_count: i64 = 0;
    var has_v6: bool = false;
    var i: i64 = 0;
    while i < approved.len {
        if approved[i].family == 6 {
            has_v6 = true;
            break;
        }
        i += 1;
    }
    let pref_family: i32 = if has_v6 {
        6
    } else {
        4
    };
    i = 0;
    while i < approved.len {
        let ep = approved[i];
        if ep.family == pref_family {
            if pref_count < CONNECT_CANDIDATES_MAX && !eyeballs_contains_endpoint(pref, pref_count, ep) {
                pref[pref_count] = ep;
                pref_count += 1;
            }
        } else {
            if alt_count < CONNECT_CANDIDATES_MAX && !eyeballs_contains_endpoint(alt, alt_count, ep) {
                alt[alt_count] = ep;
                alt_count += 1;
            }
        }
        i += 1;
    }
    var out_count: i64 = 0;
    var p_idx: i64 = 0;
    var a_idx: i64 = 0;
    while out_count < CONNECT_CANDIDATES_MAX && (p_idx < pref_count || a_idx < alt_count) {
        if p_idx < pref_count {
            out[out_count] = pref[p_idx];
            out_count += 1;
            p_idx += 1;
        }
        if out_count < CONNECT_CANDIDATES_MAX && a_idx < alt_count {
            out[out_count] = alt[a_idx];
            out_count += 1;
            a_idx += 1;
        }
    }
    return out_count;
}

fn eyeballs_init_connect_deadline(state: ConnectEyeballsState&, now_ms: i64) {
    if state.config.connect_timeout_ms > 0 && state.connect_deadline_ms < 0 {
        state.connect_deadline_ms = now_ms + state.config.connect_timeout_ms;
    }
}

fn eyeballs_begin_resolution_delay(
    state: ConnectEyeballsState&,
    v4_only_approved: const silly_transport::Endpoint[:],
    now_ms: i64,
) {
    state.candidate_count = eyeballs_interleave_candidates(v4_only_approved, state.candidates);
    state.next_index = 0;
    eyeballs_init_connect_deadline(state, now_ms);
    if state.config.name_resolution_delay_ms > 0 {
        state.phase = ConnectEyeballsPhase.ResolutionDelay;
        state.resolution_delay_deadline_ms = now_ms + state.config.name_resolution_delay_ms;
    } else {
        state.phase = ConnectEyeballsPhase.Racing;
        state.resolution_delay_deadline_ms = -1;
    }
}

fn eyeballs_deliver_candidates(
    state: ConnectEyeballsState&,
    all_approved: const silly_transport::Endpoint[:],
    now_ms: i64,
) {
    state.candidate_count = eyeballs_interleave_candidates(all_approved, state.candidates);
    state.next_index = 0;
    eyeballs_init_connect_deadline(state, now_ms);
    state.resolution_delay_deadline_ms = -1;
    if state.candidate_count == 0 {
        state.phase = ConnectEyeballsPhase.Failed;
        state.failure_kind = ConnectFailureKind.DnsFailed;
        state.attempt_delay_deadline_ms = -1;
        return;
    }
    state.phase = ConnectEyeballsPhase.Racing;
}

fn eyeballs_close_attempt<Close>(attempt: ConnectEyeballsAttempt&) {
    if attempt.active && attempt.fd >= 0 {
        var c = Close {
        };
        c.close(attempt.fd);
    }
    attempt.active = false;
    attempt.fd = -1;
    attempt.candidate_index = -1;
}

fn eyeballs_finish_winner<Close>(
    state: ConnectEyeballsState&,
    fd: i32,
    ep: silly_transport::Endpoint,
    loser: ConnectEyeballsAttempt&,
) -> bool {
    state.winning_fd = fd;
    state.winning_endpoint = ep;
    eyeballs_close_attempt<Close>(loser);
    state.phase = ConnectEyeballsPhase.Connected;
    state.attempt_delay_deadline_ms = -1;
    state.resolution_delay_deadline_ms = -1;
    return true;
}

fn eyeballs_poll_attempt<Finish, Close>(
    state: ConnectEyeballsState&,
    attempt: ConnectEyeballsAttempt&,
    other: ConnectEyeballsAttempt&,
    ev: i32,
) -> bool {
    if !attempt.active || ev == 0 {
        return false;
    }
    var err: i32 = 0;
    var f = Finish {
    };
    let status = f.finish(attempt.fd, err);
    if status == ConnectDialStatus.Ready {
        let fd = attempt.fd;
        let ep = attempt.endpoint;
        attempt.active = false;
        attempt.fd = -1;
        return eyeballs_finish_winner<Close>(state, fd, ep, other);
    }
    if status == ConnectDialStatus.Error {
        eyeballs_close_attempt<Close>(attempt);
        state.last_system_error = err;
        state.failure_kind = ConnectFailureKind.UpstreamConnectFailed;
        state.attempt_delay_deadline_ms = 0;
    }
    return false;
}

fn eyeballs_can_launch(state: ConnectEyeballsState&, now_ms: i64) -> bool {
    if state.next_index >= state.candidate_count {
        return false;
    }
    if state.attempt_0.active && state.attempt_1.active {
        return false;
    }
    if !state.attempt_0.active && !state.attempt_1.active {
        return true;
    }
    if state.config.connection_attempt_delay_ms <= 0 {
        return true;
    }
    return state.attempt_delay_deadline_ms >= 0 && now_ms >= state.attempt_delay_deadline_ms;
}

fn eyeballs_launch_next<Dial, Close>(state: ConnectEyeballsState&, now_ms: i64) -> bool {
    while eyeballs_can_launch(state, now_ms) {
        let idx = state.next_index;
        let ep = state.candidates[idx];
        state.next_index += 1;
        var fd: i32 = -1;
        var err: i32 = 0;
        var d = Dial {
        };
        let status = d.dial(ep, fd, err);
        if status == ConnectDialStatus.Ready {
            if state.attempt_0.active {
                eyeballs_close_attempt<Close>(state.attempt_0);
            }
            if state.attempt_1.active {
                eyeballs_close_attempt<Close>(state.attempt_1);
            }
            state.winning_fd = fd;
            state.winning_endpoint = ep;
            state.phase = ConnectEyeballsPhase.Connected;
            state.attempt_delay_deadline_ms = -1;
            state.resolution_delay_deadline_ms = -1;
            return true;
        }
        if status == ConnectDialStatus.Pending {
            if !state.attempt_0.active {
                state.attempt_0.fd = fd;
                state.attempt_0.endpoint = ep;
                state.attempt_0.active = true;
                state.attempt_0.candidate_index = idx;
            } else {
                state.attempt_1.fd = fd;
                state.attempt_1.endpoint = ep;
                state.attempt_1.active = true;
                state.attempt_1.candidate_index = idx;
            }
            if state.next_index < state.candidate_count {
                state.attempt_delay_deadline_ms = now_ms + state.config.connection_attempt_delay_ms;
            } else {
                state.attempt_delay_deadline_ms = -1;
            }
        } else {
            state.last_system_error = err;
            state.failure_kind = ConnectFailureKind.UpstreamConnectFailed;
        }
    }
    return false;
}

fn eyeballs_step<Dial, Finish, Close>(
    state: ConnectEyeballsState&,
    ev0: i32,
    ev1: i32,
    now_ms: i64,
) -> bool {
    if state.phase == ConnectEyeballsPhase.Connected || state.phase == ConnectEyeballsPhase.Failed {
        return true;
    }
    if state.connect_deadline_ms >= 0 && now_ms >= state.connect_deadline_ms {
        eyeballs_close_attempt<Close>(state.attempt_0);
        eyeballs_close_attempt<Close>(state.attempt_1);
        state.phase = ConnectEyeballsPhase.Failed;
        state.failure_kind = ConnectFailureKind.ConnectTimeout;
        state.resolution_delay_deadline_ms = -1;
        state.attempt_delay_deadline_ms = -1;
        return true;
    }
    if state.phase == ConnectEyeballsPhase.WaitingResolution {
        return false;
    }
    if state.phase == ConnectEyeballsPhase.ResolutionDelay {
        if state.resolution_delay_deadline_ms >= 0 && now_ms >= state.resolution_delay_deadline_ms {
            state.phase = ConnectEyeballsPhase.Racing;
            state.resolution_delay_deadline_ms = -1;
        } else {
            return false;
        }
    }
    if eyeballs_poll_attempt<Finish, Close>(state, state.attempt_0, state.attempt_1, ev0) {
        return true;
    }
    if eyeballs_poll_attempt<Finish, Close>(state, state.attempt_1, state.attempt_0, ev1) {
        return true;
    }
    if eyeballs_launch_next<Dial, Close>(state, now_ms) {
        return true;
    }
    if !state.attempt_0.active && !state.attempt_1.active && state.next_index >= state.candidate_count {
        state.phase = ConnectEyeballsPhase.Failed;
        if state.failure_kind == ConnectFailureKind.None {
            state.failure_kind = ConnectFailureKind.UpstreamConnectFailed;
        }
        state.attempt_delay_deadline_ms = -1;
        return true;
    }
    return false;
}

fn eyeballs_min_deadline(a: i64, b: i64) -> i64 {
    if a < 0 {
        return b;
    }
    if b < 0 {
        return a;
    }
    return if a < b {
        a
    } else {
        b
    };
}

fn eyeballs_next_deadline_ms(state: ConnectEyeballsState&) -> i64 {
    if state.phase == ConnectEyeballsPhase.Connected || state.phase == ConnectEyeballsPhase.Failed {
        return -1;
    }
    var d: i64 = state.connect_deadline_ms;
    if state.phase == ConnectEyeballsPhase.ResolutionDelay {
        d = eyeballs_min_deadline(d, state.resolution_delay_deadline_ms);
    }
    if state.phase == ConnectEyeballsPhase.Racing && state.next_index < state.candidate_count {
        if !state.attempt_0.active || !state.attempt_1.active {
            d = eyeballs_min_deadline(d, state.attempt_delay_deadline_ms);
        }
    }
    return d;
}

fn eyeballs_cancel<Close>(state: ConnectEyeballsState&) {
    eyeballs_close_attempt<Close>(state.attempt_0);
    eyeballs_close_attempt<Close>(state.attempt_1);
    if state.winning_fd >= 0 {
        var c = Close {
        };
        c.close(state.winning_fd);
        state.winning_fd = -1;
    }
    state.phase = ConnectEyeballsPhase.Failed;
    state.failure_kind = ConnectFailureKind.Cancelled;
    state.resolution_delay_deadline_ms = -1;
    state.attempt_delay_deadline_ms = -1;
}
