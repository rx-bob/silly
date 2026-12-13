namespace silly;

import src.handlers.context;
import src.response.response;
import src.response.response_errors;
import src.server.connection.connection;
import src.server.core.server_loop;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.tunnel.tunnel_io;
import src.tunnel.tunnel_slots;
import src.tunnel.tunnel_types;

fn accept_tunnel_with<A, S>(ctx: Context<A, S> & , upstream: silly_transport::Descriptor,
    options: TunnelAcceptOptions = TunnelAcceptOptions {
    }) -> ResponseError {
        let pending = ctx.response.tunnel_accept;
        guard pending else {
            return ResponseError.InvalidState;
        }
        if pending.selected {
            return ResponseError.AlreadyStarted;
        }
        if upstream.fd < 0 {
            return ResponseError.InvalidState;
        }
        if ctx.response.phase == ResponsePhase.Empty {
            let init_status = if options.status == 101 {
                200
            } else {
                options.status
            };
            let err = begin_response(ctx.response, init_status);
            if err != ResponseError.None {
                return err;
            }
            let prep = prepare_response(ctx.response);
            if prep != ResponseError.None {
                return prep;
            }
        } else if ctx.response.phase == ResponsePhase.Preparing {
            let prep = prepare_response(ctx.response);
            if prep != ResponseError.None {
                return prep;
            }
        } else if ctx.response.phase != ResponsePhase.Prepared {
            return ResponseError.InvalidState;
        }
        pending.selected = true;
        pending.status = options.status;
        pending.upstream = upstream;
        pending.connect_pending = options.connect_pending;
        pending.tls_provider = options.tls_provider;
        pending.tls_context = options.tls_context;
        pending.tls_session = options.tls_session;
        pending.lease_id = options.lease_id;
        return ResponseError.None;
    }

fn accept_tunnel<A, S>(ctx: Context<A, S> & , upstream: silly_transport::Descriptor,
    status: i32 = 101) -> ResponseError {
        return accept_tunnel_with(ctx, upstream, TunnelAcceptOptions {
            status: status,
            ..
        });
    }

fn release_tunnel_accept(accept: TunnelAccept&) {
    if accept.tls_session != 0 {
        let session = accept.tls_session;
        accept.tls_session = 0;
        silly_transport::silly_native_tls_release(accept.tls_provider, session);
    }
    silly_transport::close(accept.upstream);
    accept.selected = false;
    accept.connect_pending = false;
    accept.tls_provider = 0;
    accept.tls_context = 0;
    accept.lease_id = 0;
}

fn tunnel_format_101_head(response: Response, out: u8[>..]&) {
    out.append("HTTP/1.1 101 Switching Protocols\r\n");
    let count = response_head_count(response);
    for i in count {
        let field = response.header_fields[i];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
        out.append(name);
        out.append(": ");
        out.append(value);
        out.append("\r\n");
    }
    out.append("\r\n");
}

fn enter_tunnel_phase(tunnels: TunnelStorage&, connection: Connection&, accept: TunnelAccept&,
    head: const u8[:], staging: const u8[:], now: i64) -> bool {
        if !accept.selected || tunnels.slots.len == 0 {
            release_tunnel_accept(accept);
            return false;
        }
        let slot_index = tunnel_allocate_slot(tunnels, connection.slot, connection.generation, now);
        if slot_index < 0 {
            release_tunnel_accept(accept);
            return false;
        }
        let slot .= tunnels.slots[slot_index];
        if head.len > tunnel_ring_free(slot.us_to_ds) || staging.len > tunnel_ring_free(slot.ds_to_us) {
            tunnel_release_slot(tunnels, slot_index);
            release_tunnel_accept(accept);
            return false;
        }
        if head.len > 0 {
            tunnel_ring_push(slot.us_to_ds, head);
        }
        if staging.len > 0 {
            tunnel_ring_push(slot.ds_to_us, staging);
        }
        slot.upstream = accept.upstream;
        slot.us_tls_provider = accept.tls_provider;
        slot.us_tls_context = accept.tls_context;
        slot.us_tls_session = accept.tls_session;
        slot.lease_id = accept.lease_id;
        if accept.connect_pending {
            slot.connect_phase = TunnelConnectPhase.Connecting;
        } else if accept.tls_provider != 0 && accept.tls_context != 0 && accept.tls_session == 0 {
            slot.us_tls_session = silly_transport::create_tls_session(accept.tls_provider,
                accept.tls_context, slot.upstream.fd);
            if slot.us_tls_session == 0 {
                tunnel_release_slot(tunnels, slot_index);
                accept.upstream.fd = -1;
                accept.selected = false;
                return false;
            }
            slot.connect_phase = TunnelConnectPhase.TlsHandshake;
        } else {
            slot.connect_phase = TunnelConnectPhase.Connected;
        }
        accept.upstream.fd = -1;
        accept.tls_session = 0;
        accept.selected = false;
        connection.tunnel_slot = slot_index as i32;
        connection.phase = ConnectionPhase.Tunnel;
        connection.close_after_reply = true;
        connection.staged_read = connection.staged_bytes;
        connection.head_bytes = 0;
        connection.head_sent = 0;
        connection.body_bytes = 0;
        connection.body_sent = 0;
        connection.terminal_bytes = 0;
        connection.terminal_sent = 0;
        connection.tls_want = 0;
        connection.tls_operation = 0;
        connection.tls_write_len = 0;
        connection.active_ms = now;
        return true;
    }

fn service_tunnel_connection<D, O>(storage: ServerStorage&, options: ServerOptions,
    now: i64, driver: D&, index: i64) {
        let connection .= storage.connections[index];
        let slot_index = connection.tunnel_slot;
        let ds_events = storage.events[index + 2];
        let us_events = if slot_index >= 0 && slot_index < storage.tunnels.slots.len {
            storage.events[2 + storage.connections.len + slot_index]
        } else {
            0
        };
        let outcome = tunnel_pump_turn(storage.tunnels, connection, TunnelPumpParams {
            ds_events: ds_events,
            us_events: us_events,
            budget: options.work_bytes_per_turn,
            io_timeout_ms: options.tunnel.io_timeout_ms,
            now: now,
        });
        if outcome == TunnelTurnOutcome.ClosedClean {
            tunnel_close_connection(storage.tunnels, connection);
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Delivered, O);
        } else if outcome == TunnelTurnOutcome.Failed {
            tunnel_close_connection(storage.tunnels, connection);
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
        }
    }
