namespace silly;

import src.handlers.context;
import src.handlers.endpoint;
import src.http2.session.connection;
import src.response.informational;
import src.response.response;
import src.server.connection.connection;
import src.streaming.core.stream_driver;
import src.tunnel.connect.connect_addr;
import src.tunnel.connect.connect_dialer;
import src.tunnel.connect.connect_dialer_types;
import src.tunnel.connect.connect_types;
import src.tunnel.tunnel;
import src.tunnel.tunnel_types;

fn bind_connect_offer_h1(offer: InformationalOffer&, tunnels: TunnelStorage?, connection: Connection&) {
    if !tunnels {
        return;
    }
    offer.connect_dialer .= tunnels.connect_dialer;
    offer.connect_now_ms = connection.turn_ms;
    offer.connect_owner = ConnectOwnerKey {
        is_h2: false,
        owner_slot: connection.slot,
        conn_gen: connection.generation,
        req_gen: connection.request_generation,
    };
}

fn bind_connect_offer_h2(offer: InformationalOffer&, tunnels: TunnelStorage?, key: H2StreamKey, now: i64) {
    if !tunnels {
        return;
    }
    offer.connect_dialer .= tunnels.connect_dialer;
    offer.connect_now_ms = now;
    offer.connect_owner = ConnectOwnerKey {
        is_h2: true,
        owner_slot: key.slot,
        conn_gen: key.connection_generation,
        req_gen: key.slot_generation,
    };
}

fn connect_prefix_resume_active<A, S>(ctx: Context<A, S> & ) -> bool {
    let offer = ctx.informational_output;
    if !offer {
        return false;
    }
    let dialer = offer.connect_dialer;
    if !dialer {
        return false;
    }
    return connect_dialer_find_owner(dialer, offer.connect_owner) >= 0;
}

fn h1_prefix_poll_wait_ms<S>(tunnels: TunnelStorage?, index: i64, connection: Connection&,
    slot: StreamSlot<S>&, now: i64) -> i64 {
        if !tunnels {
            return max(0, slot.prefix_poll_at - now);
        }
        let dialer .= tunnels.connect_dialer;
        let owner = ConnectOwnerKey {
            is_h2: false,
            owner_slot: index,
            conn_gen: connection.generation,
            req_gen: connection.request_generation,
        };
        let idx = connect_dialer_find_owner(dialer, owner);
        if idx >= 0 {
            if connect_dialer_slot_ready(dialer, idx) {
                return 0;
            }
            return connect_dialer_wait_ms(dialer, now);
        }
        return max(0, slot.prefix_poll_at - now);
    }

fn h1_cancel_connect_owner(tunnels: TunnelStorage?, index: i64, connection: Connection&) {
    if tunnels {
        connect_dialer_cancel_owner(tunnels.connect_dialer, ConnectOwnerKey {
            is_h2: false,
            owner_slot: index,
            conn_gen: connection.generation,
            req_gen: connection.request_generation,
        });
    }
}

fn h1_prefix_ready<S>(dialer: ConnectDialer&, index: i64, connection: Connection&,
    slot: StreamSlot<S>&, now: i64) -> bool {
        let state = h1_connect_prefix_check(dialer, index, connection, now);
        if state == 1 {
            return false;
        }
        if state == 0 {
            if now < slot.prefix_poll_at {
                return false;
            }
            if !slot.start.prefix_index.retrying {
                let result = file_status(slot.start.prefix_file);
                if result.status == FileStatus.Pending {
                    slot.prefix_poll_at = now + 1;
                    return false;
                }
            }
        }
        return true;
    }

fn h1_connect_prefix_check(dialer: ConnectDialer&, index: i64, connection: Connection&, now: i64) -> i32 {
    let owner = ConnectOwnerKey {
        is_h2: false,
        owner_slot: index,
        conn_gen: connection.generation,
        req_gen: connection.request_generation,
    };
    let idx = connect_dialer_find_owner(dialer, owner);
    if idx < 0 {
        return 0;
    }
    if connect_dialer_slot_ready(dialer, idx) {
        return 2;
    }
    return 1;
}

fn h2_prefix_poll_wait_ms<S>(dialer: ConnectDialer&, key: H2StreamKey, slot: StreamSlot<S>&, now: i64) -> i64 {
    let owner = ConnectOwnerKey {
        is_h2: true,
        owner_slot: key.slot,
        conn_gen: key.connection_generation,
        req_gen: key.slot_generation,
    };
    let idx = connect_dialer_find_owner(dialer, owner);
    if idx >= 0 {
        if connect_dialer_slot_ready(dialer, idx) {
            return 0;
        }
        return connect_dialer_wait_ms(dialer, now);
    }
    return max(0, slot.prefix_poll_at - now);
}

fn h2_connect_prefix_ready(dialer: ConnectDialer&, key: H2StreamKey) -> i32 {
    let owner = ConnectOwnerKey {
        is_h2: true,
        owner_slot: key.slot,
        conn_gen: key.connection_generation,
        req_gen: key.slot_generation,
    };
    let idx = connect_dialer_find_owner(dialer, owner);
    if idx < 0 {
        return 0;
    }
    if connect_dialer_slot_ready(dialer, idx) {
        return 2;
    }
    return 1;
}

fn connect_emit_status<A, S>(ctx: Context<A, S> & , status: i32) {
    let _ = begin_response(ctx.response, status);
    let _ = prepare_response(ctx.response);
}

fn connect_emit_405<A, S>(ctx: Context<A, S> & ) {
    let _ = begin_response(ctx.response, 405);
    let _ = add_header(ctx.response, "Allow", "CONNECT");
    let _ = prepare_response(ctx.response);
}

fn connect_accept_or_fail<A, S>(ctx: Context<A, S> & , outcome: ConnectOutcome,
    winning_fd: silly_transport::Descriptor) -> ConnectOutcome {
        if outcome.ok {
            let err = accept_tunnel_with(ctx, winning_fd, TunnelAcceptOptions {
                status: 200,
                connect_pending: false,
                ..
            });
            if err != ResponseError.None {
                var close_desc = winning_fd;
                silly_transport::close(close_desc);
                connect_emit_status(ctx, 503);
                return ConnectOutcome {
                    ok: false,
                    failure: ConnectFailureKind.CapacityExceeded,
                    ..
                };
            }
            return outcome;
        }
        connect_emit_status(ctx, connect_outcome_http_status(outcome));
        return outcome;
    }

fn connect_allow_target(method: const u8[:], target: const u8[:]) -> const u8[:] {
    if method == "CONNECT" {
        return "/";
    }
    return target;
}

fn connect_decline_prefix<A, S>(ctx: Context<A, S> & ) {
    if clean_prefix_attempt(ctx) {
        ctx.attempt_disposition = AttemptDisposition.Declined;
    } else if ctx.response.phase != ResponsePhase.Failed && ctx.response.phase != ResponsePhase.Cancelled {
        fail_response(ctx.response, ResponseError.InvalidState);
    }
}

fn forward_connect<A, S>(ctx: Context<A, S> & , policy: ConnectPolicy) -> ConnectOutcome {
    if ctx.request.method != "CONNECT" {
        if policy.decline_non_connect && ctx.prefix_attempt {
            connect_decline_prefix(ctx);
            return ConnectOutcome {
                ok: false,
                failure: ConnectFailureKind.MethodNotAllowed,
                ..
            };
        }
        connect_emit_405(ctx);
        return ConnectOutcome {
            ok: false,
            failure: ConnectFailureKind.MethodNotAllowed,
            ..
        };
    }
    let offer = ctx.informational_output;
    if !offer {
        connect_emit_status(ctx, 503);
        return ConnectOutcome {
            ok: false,
            failure: ConnectFailureKind.CapacityExceeded,
            ..
        };
    }
    let dialer = offer.connect_dialer;
    if !dialer {
        connect_emit_status(ctx, 503);
        return ConnectOutcome {
            ok: false,
            failure: ConnectFailureKind.CapacityExceeded,
            ..
        };
    }
    let owner = offer.connect_owner;
    let existing = connect_dialer_find_owner(dialer, owner);
    if existing >= 0 {
        var winning_fd = silly_transport::Descriptor {
        };
        var outcome = ConnectOutcome {
        };
        let _ = connect_dialer_take_result(dialer, existing, outcome, winning_fd);
        return connect_accept_or_fail(ctx, outcome, winning_fd);
    }
    let res = connect_dialer_start(dialer, owner, ctx.request.target, policy, offer.connect_now_ms);
    if res.parked {
        let start .= ctx.stream_start;
        if start {
            start.prefix_pending = true;
        }
        ctx.attempt_disposition = AttemptDisposition.Pending;
        return ConnectOutcome {
            ok: true,
            ..
        };
    }
    return connect_accept_or_fail(ctx, res.outcome, res.winning_fd);
}
