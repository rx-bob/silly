namespace silly;

import src.http2.session.admission.permits;
import src.http2.session.connection;
import src.http2.session.frame_events;
import src.http2.session.output;
import src.http2.session.responses;
import src.http2.session.streams;
import src.http2.session.windows;
import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.core.server_options;
import src.tunnel.tunnel_handshake;
import src.tunnel.tunnel_io;
import src.tunnel.tunnel_slots;
import src.tunnel.tunnel_types;

fn h2_tunnel_retained_bytes(owner: H2OwnerStorage&, session: H2ConnectionState&) -> i64 {
    let tunnels = owner.tunnels;
    guard tunnels else {
        return 0;
    }
    var retained: i64 = 0;
    for key in session.live_keys {
        if !h2_stream_current(owner.streams, key) {
            continue;
        }
        let stream .= owner.streams.slots[key.slot];
        if stream.mode == H2StreamMode.Tunnel && stream.tunnel_index >= 0
            && stream.tunnel_index < tunnels.slots.len {
                let slot .= tunnels.slots[stream.tunnel_index];
                if slot.active {
                    retained += tunnel_ring_len(slot.ds_to_us);
                }
        }
    }
    return retained;
}

fn h2_tunnel_restore_connection_credit(owner: H2OwnerStorage&, session: H2ConnectionState&) {
    let retained = h2_tunnel_retained_bytes(owner, session);
    h2_receive_target(session.window, max(H2_INITIAL_CREDIT, session.limits.input_window_bytes), retained);
}

fn h2_tunnel_update_stream_credit(session: H2ConnectionState&, stream: H2StreamSlot&, slot: TunnelSlot&) {
    let target = min(TUNNEL_RING_CAP, min(H2_INITIAL_CREDIT, session.limits.input_window_bytes));
    let retained = tunnel_ring_len(slot.ds_to_us);
    h2_receive_target(stream.window, target, retained);
}

fn h2_tunnel_enter(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    accept: TunnelAccept&, now: i64) -> bool {
        if !accept.selected || !h2_stream_current(owner.streams, key) {
            return false;
        }
        let tunnels = owner.tunnels;
        guard tunnels else {
            return false;
        }
        if tunnels.slots.len == 0 {
            return false;
        }
        let slot_index = tunnel_allocate_slot(tunnels, key.connection_slot, key.connection_generation, now);
        if slot_index < 0 {
            return false;
        }
        let slot .= tunnels.slots[slot_index];
        let stream .= owner.streams.slots[key.slot];
        let request .= owner.requests[key.slot];
        if request.request_count > request.input_delivered {
            let body = h2_request_payload(owner, key.slot);
            let pending = body[request.input_delivered..request.request_count];
            if pending.len > tunnel_ring_free(slot.ds_to_us) {
                tunnel_release_slot(tunnels, slot_index);
                return false;
            }
            tunnel_ring_push(slot.ds_to_us, pending);
            request.input_delivered = request.request_count;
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

        stream.mode = H2StreamMode.Tunnel;
        stream.tunnel_index = slot_index;
        if stream.phase == H2StreamPhase.HalfClosedRemote {
            slot.ds_eof = true;
        }
        request.stream_dispatched = true;
        request.response_ready = true;
        request.output_finished = false;
        request.discard_body = false;
        h2_release_permits(session, request);
        h2_tunnel_update_stream_credit(session, stream, slot);
        h2_tunnel_restore_connection_credit(owner, session);
        h2_mark_ready(owner, session, key);
        return true;
    }

fn h2_tunnel_release(owner: H2OwnerStorage&, session: H2ConnectionState&, stream: H2StreamSlot&) {
    if stream.mode != H2StreamMode.Tunnel {
        return;
    }
    let slot_index = stream.tunnel_index;
    stream.mode = H2StreamMode.Normal;
    stream.tunnel_index = -1;
    if slot_index >= 0 {
        let tunnels = owner.tunnels;
        if tunnels {
            tunnel_release_slot(tunnels, slot_index);
        }
    }
    h2_tunnel_restore_connection_credit(owner, session);
}

fn h2_tunnel_ds_eof(owner: H2OwnerStorage&, stream: H2StreamSlot&) -> bool {
    if stream.mode != H2StreamMode.Tunnel {
        return false;
    }
    let tunnels = owner.tunnels;
    guard tunnels else {
        return false;
    }
    if stream.tunnel_index < 0 || stream.tunnel_index >= tunnels.slots.len {
        return true;
    }
    let slot .= tunnels.slots[stream.tunnel_index];
    return !slot.active || slot.ds_eof;
}

fn h2_tunnel_receive_data(owner: H2OwnerStorage&, session: H2ConnectionState&, stream: H2StreamSlot&,
    data: u8[:]) -> bool {
        let tunnels = owner.tunnels;
        guard tunnels else {
            return false;
        }
        if stream.tunnel_index < 0 || stream.tunnel_index >= tunnels.slots.len {
            return false;
        }
        let slot .= tunnels.slots[stream.tunnel_index];
        if !slot.active || slot.ds_eof || data.len > tunnel_ring_free(slot.ds_to_us) {
            return false;
        }
        if data.len > 0 {
            tunnel_ring_push(slot.ds_to_us, data);
        }
        h2_tunnel_update_stream_credit(session, stream, slot);
        h2_tunnel_restore_connection_credit(owner, session);
        return true;
    }

fn h2_tunnel_slot_ready(owner: H2OwnerStorage&, session: H2ConnectionState&, stream: H2StreamSlot&) -> bool {
    let tunnels = owner.tunnels;
    guard tunnels else {
        return false;
    }
    if stream.tunnel_index < 0 || stream.tunnel_index >= tunnels.slots.len {
        return false;
    }
    let slot .= tunnels.slots[stream.tunnel_index];
    if !slot.active {
        return false;
    }
    if !tunnel_ring_empty(slot.us_to_ds) {
        return min(stream.window.send, session.window.send) > 0;
    }
    return slot.us_eof && !slot.ds_write_shutdown;
}

fn h2_tunnel_schedule_slot(owner: H2OwnerStorage&, session: H2ConnectionState&, stream: H2StreamSlot&) -> bool {
    let tunnels = owner.tunnels;
    guard tunnels else {
        return false;
    }
    if stream.tunnel_index < 0 || stream.tunnel_index >= tunnels.slots.len {
        return false;
    }
    let slot .= tunnels.slots[stream.tunnel_index];
    if !slot.active {
        return false;
    }
    let used = tunnel_ring_len(slot.us_to_ds);
    let frame_cap = min(session.settings.max_frame_size, H2_FRAME_PAYLOAD);
    let send_cap = min(stream.window.send, session.window.send);
    let amount = min(used, min(frame_cap, send_cap));
    if amount > 0 {
        let end_stream = slot.us_eof && used == amount;
        if !h2_offer_tunnel_data(session.offer, session.window, stream, slot.us_to_ds, amount, end_stream) {
            return false;
        }
        if end_stream {
            slot.ds_write_shutdown = true;
        }
        if !tunnel_ring_empty(slot.us_to_ds) && min(stream.window.send, session.window.send) <= 0 {
            slot.us_read_armed = false;
        }
        return true;
    }
    if used > 0 && send_cap <= 0 {
        slot.us_read_armed = false;
        return false;
    }
    if used == 0 && slot.us_eof && !slot.ds_write_shutdown {
        if !h2_offer_data(session.offer, session.window, stream, "", true) {
            return false;
        }
        slot.ds_write_shutdown = true;
        return true;
    }
    return false;
}

fn h2_tunnel_sync_read_arm(owner: H2OwnerStorage&, session: H2ConnectionState&) {
    let tunnels = owner.tunnels;
    guard tunnels else {
        return;
    }
    for key in session.live_keys {
        if !h2_stream_current(owner.streams, key) {
            continue;
        }
        let stream .= owner.streams.slots[key.slot];
        if stream.mode != H2StreamMode.Tunnel || stream.tunnel_index < 0
            || stream.tunnel_index >= tunnels.slots.len {
                continue;
        }
        let slot .= tunnels.slots[stream.tunnel_index];
        if !slot.active {
            continue;
        }
        if min(stream.window.send, session.window.send) > 0 {
            slot.us_read_armed = true;
        } else if !tunnel_ring_empty(slot.us_to_ds) {
            slot.us_read_armed = false;
        }
    }
}

fn h2_tunnel_deliver_end<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    turn: H2Turn&, driver: D&) {
        let stream .= owner.streams.slots[key.slot];
        let tunnels = owner.tunnels;
        if !tunnels || stream.tunnel_index < 0 || stream.tunnel_index >= tunnels.slots.len {
            h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Delivered, O);
            return;
        }
        let slot .= tunnels.slots[stream.tunnel_index];
        slot.ds_eof = true;
        var progress = false;
        if slot.connect_phase == TunnelConnectPhase.Connected {
            let before = tunnel_ring_len(slot.ds_to_us);
            if !tunnel_drain_to_us(slot, turn.options.work_bytes_per_turn, progress) {
                h2_reset_request(owner, session, key.stream_id, 2, driver, turn.hooks, O);
                return;
            }
            if tunnel_ring_len(slot.ds_to_us) < before {
                h2_tunnel_update_stream_credit(session, stream, slot);
                h2_tunnel_restore_connection_credit(owner, session);
            }
            if tunnel_ring_empty(slot.ds_to_us) && !slot.us_write_shutdown {
                if tunnel_us_shutdown_write(slot) {
                    slot.us_write_shutdown = true;
                    progress = true;
                }
            }
        }
        if progress {
            slot.last_progress_ms = turn.now;
        }
        if stream.phase == H2StreamPhase.HalfClosedLocal {
            if tunnel_ring_empty(slot.ds_to_us) && slot.us_write_shutdown {
                h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Delivered, O);
            }
            return;
        }
        h2_stream_end(owner.streams, session.streams, key, true);
    }

struct H2TunnelStreamEvent {
    key: H2StreamKey,
    us_events: i32,
}

fn h2_tunnel_pump_stream<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&,
    connection: Connection&, turn: H2Turn&, driver: D&, event: H2TunnelStreamEvent) {
        let tunnels = owner.tunnels;
        guard tunnels else {
            return;
        }
        let key = event.key;
        let stream .= owner.streams.slots[key.slot];
        let slot .= tunnels.slots[stream.tunnel_index];
        if (event.us_events & silly_transport::ERROR) != 0
            || timeout_elapsed(turn.now, slot.last_progress_ms, turn.options.tunnel.io_timeout_ms) {
                h2_reset_request(owner, session, key.stream_id, 2, driver, turn.hooks, O);
                return;
        }
        var progress = false;
        if slot.connect_phase != TunnelConnectPhase.Connected {
            if !tunnel_handshake_step(slot, event.us_events) {
                h2_reset_request(owner, session, key.stream_id, 2, driver, turn.hooks, O);
                return;
            }
            if slot.connect_phase == TunnelConnectPhase.Connected {
                progress = true;
            }
        }
        if slot.connect_phase == TunnelConnectPhase.Connected {
            let before_ds = tunnel_ring_len(slot.ds_to_us);
            if !tunnel_drain_to_us(slot, turn.options.work_bytes_per_turn, progress) {
                h2_reset_request(owner, session, key.stream_id, 2, driver, turn.hooks, O);
                return;
            }
            if tunnel_ring_len(slot.ds_to_us) < before_ds {
                h2_tunnel_update_stream_credit(session, stream, slot);
                h2_tunnel_restore_connection_credit(owner, session);
            }
            let us_read = tunnel_read_us(slot, turn.options.work_bytes_per_turn, progress);
            if us_read < 0 {
                h2_reset_request(owner, session, key.stream_id, 2, driver, turn.hooks, O);
                return;
            }
            if us_read > 0 || slot.us_eof {
                h2_mark_ready(owner, session, key);
            }
            if !tunnel_ring_empty(slot.us_to_ds) && min(stream.window.send, session.window.send) <= 0 {
                slot.us_read_armed = false;
            }
            if slot.ds_eof && tunnel_ring_empty(slot.ds_to_us) && !slot.us_write_shutdown {
                if tunnel_us_shutdown_write(slot) {
                    slot.us_write_shutdown = true;
                    progress = true;
                }
            }
        }
        if progress {
            slot.last_progress_ms = turn.now;
            connection.active_ms = turn.now;
        }
        if slot.ds_eof && slot.us_eof && tunnel_ring_empty(slot.ds_to_us)
            && tunnel_ring_empty(slot.us_to_ds) && slot.ds_write_shutdown && slot.us_write_shutdown {
                h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Delivered, O);
        }
    }

fn h2_tunnel_pump<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    turn: H2Turn&, driver: D&) {
        let tunnels = owner.tunnels;
        guard tunnels else {
            return;
        }
        let keys = session.live_keys;
        for key in keys {
            if !h2_stream_current(owner.streams, key) {
                continue;
            }
            let stream .= owner.streams.slots[key.slot];
            if stream.mode != H2StreamMode.Tunnel || stream.tunnel_index < 0
                || stream.tunnel_index >= tunnels.slots.len {
                    continue;
            }
            let slot .= tunnels.slots[stream.tunnel_index];
            if !slot.active {
                continue;
            }
            let us_events = if stream.tunnel_index < turn.tunnel_events.len {
                turn.tunnel_events[stream.tunnel_index]
            } else {
                0
            };
            h2_tunnel_pump_stream(owner, session, connection, turn, driver, H2TunnelStreamEvent {
                key: key,
                us_events: us_events,
            }, O);
        }
    }
