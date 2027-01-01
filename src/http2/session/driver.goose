namespace silly;

import src.http2.session.admission.delay;
import src.http2.session.connection;
import src.http2.session.drain.lifecycle;
import src.http2.session.drain.types;
import src.http2.session.frame_events;
import src.http2.session.output;
import src.http2.wire.frames;
import src.observability.status.counters;
import src.server.connection.connection;
import src.server.core.server_options;
import src.server.io.server_io;
import src.tunnel.tunnel_h2;

fn h2_cancel_connection<D, O>(owner: H2OwnerStorage&, index: i64, driver: D&, hooks: HookState&) {
    if index < 0 || index >= owner.connections.len {
        return;
    }
    let session .= owner.connections[index];
    if session.generation == 0 {
        return;
    }
    let keys = session.live_keys;
    for key in keys {
        h2_force_complete_request(owner, session, key, driver, hooks, TransferOutcome.Cancelled, O);
    }
    session.generation = 0;
}

fn h2_reap_stale<D, O>(owner: H2OwnerStorage&, connection: Connection&, index: i64, driver: D&, hooks: HookState&) {
    if index < owner.connections.len && owner.connections[index].generation != 0
        && (connection.phase == ConnectionPhase.Free || owner.connections[index].generation != connection.generation) {
            h2_cancel_connection(owner, index, driver, hooks, O);
    }
}

fn h2_close_connection<D, O>(owner: H2OwnerStorage&, connection: Connection&, driver: D&, hooks: HookState&) {
    h2_cancel_connection(owner, connection.slot, driver, hooks, O);
    release_connection(connection);
}

fn h2_detect_preface<D, O>(owner: H2OwnerStorage&, connection: Connection&, staging: u8[:],
    driver: D&, hooks: HookState&, now: i64) {
        if connection.staged_bytes < http2_wire::HTTP2_PREFACE.len {
            let result = connection_read(connection, staging[connection.staged_bytes..]);
            if result.status == silly_transport::IoStatus.Ready {
                if connection.staged_bytes == 0 {
                    connection.staged_ms = now;
                }
                connection.staged_bytes += result.count;
                if result.count > 0 {
                    connection.active_ms = now;
                }
                connection.input_bytes = connection.staged_bytes;
            } else if result.status != silly_transport::IoStatus.WouldBlock
                && result.status != silly_transport::IoStatus.Interrupted {
                    h2_close_connection(owner, connection, driver, hooks, O);
                    return;
            }
        }
        let decision = http2_wire::inspect_client_preface(staging[..connection.staged_bytes]);
        if decision.status == http2_wire::PrefaceStatus.NeedMore {
            return;
        }
        connection.h2_detecting = false;
        connection.input_bytes = 0;
        if decision.status == http2_wire::PrefaceStatus.Mismatch {
            if connection.tls_protocol == silly_transport::TLS_PROTOCOL_HTTP2 {
                h2_close_connection(owner, connection, driver, hooks, O);
            }
            return;
        }
        h2_cancel_connection(owner, connection.slot, driver, hooks, O);
        let session .= owner.connections[connection.slot];
        session = H2ConnectionState {
            generation: connection.generation,
            limits: connection.http2_limits,
            streams: H2StreamConnection {
                slot: connection.slot,
                generation: connection.generation,
                max_streams: connection.http2_limits.max_streams,
                ..
            },
            endpoint_cache: connection.endpoint_cache,
            ..
        };
        connection.h2_active = true;
        connection.staged_read = http2_wire::HTTP2_PREFACE.len;
        h2_queue_initial_settings(session);
    }

fn h2_write_ready<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    turn: H2Turn&, driver: D&) -> bool {
        if !h2_schedule_output(owner, session, turn.hooks.throttle_h2, turn.now) {
            return !session.failed || session.control_count > 0;
        }
        if session.write_progress_ms < 0 {
            session.write_progress_ms = turn.now;
        }
        let offer .= session.offer;
        let parts = WireParts {
            prefix: offer.bytes[..offer.length],
        };
        let trace = H2OfferTrace {
            cursor: offer.sent,
            retry: connection.tls_operation == 2 && connection.tls_write_len > 0,
            identity: connection.tls_write_identity,
            start: connection.tls_write_start,
            length: connection.tls_write_len,
            ..
        };
        var cursor = WireCursor {
            prefix_sent: offer.sent,
            ..
        };
        let result = if connection.tls_session == 0 {
            write_wire(connection.socket, cursor, parts, turn.options.work_bytes_per_turn)
        } else {
            write_tls_wire(connection, cursor, parts, turn.options.work_bytes_per_turn)
        };
        if result.status == WireStatus.InvalidState || result.status == WireStatus.Failed {
            return false;
        }
        if result.count > 0 {
            let before = offer.sent;
            let payload = h2_offer_progress(offer, result.count);
            assert(payload >= 0);
            connection.active_ms = turn.now;
            session.write_progress_ms = turn.now;
            if h2_stream_current(owner.streams, offer.stream) {
                let request .= owner.requests[offer.stream.slot];
                if offer.informational {
                    request.informational.sent += max(0, offer.sent - 9) - max(0, before - 9);
                } else {
                    if !request.response_started {
                        status_h2_phase(turn.hooks.status_source, offer.stream, StatusPhaseSample {
                            phase: 4,
                            ..
                        });
                    }
                    request.response_started = true;
                }
                request.completion.wire_bytes += result.count;
                request.response_sent += payload;
            }
        }
        h2_observe_offer(owner, connection, offer, result, trace, turn.hooks);
        if result.count > 0 && h2_offer_empty(offer) {
            h2_commit_control_progress(owner, session, offer, turn.now);
        }
        h2_finish_offer(owner, session, offer, driver, turn, O);
        return !session.failed || session.control_count > 0 || !h2_offer_empty(offer);
    }

fn h2_finish_offer<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&,
    offer: H2WriteOffer&, driver: D&, turn: H2Turn&) {
        if h2_offer_empty(offer) && h2_stream_current(owner.streams, offer.stream) {
            let request .= owner.requests[offer.stream.slot];
            if request.timing_pending && !request.timing_suppressed && request.timing.len > 0 && !request.cancelled
                && request.output_finished
                && request.response_sent == request.response_count && request.header_started
                && request.header_sent >= request.header_block.len - request.terminal_bytes
                && request.timing[0].terminal_ms < 0 {
                    request.timing[0].terminal_ms = if turn.timing_stamp >= 0 {
                        turn.timing_stamp
                    } else {
                        timing_clock()
                    };
            }
            if request.cancelled && !h2_stream_key_equal(session.output_continuation, offer.stream) {
                h2_complete_request(owner, session, offer.stream, driver, turn.hooks, TransferOutcome.Cancelled, O);
            } else if offer.end_stream {
                status_h2_phase(turn.hooks.status_source, offer.stream, StatusPhaseSample {
                    phase: 5,
                    ..
                });
                let stream .= owner.streams.slots[offer.stream.slot];
                if stream.mode == H2StreamMode.Tunnel {
                    if stream.phase == H2StreamPhase.HalfClosedRemote {
                        if h2_tunnel_ds_eof(owner, stream) {
                            let tunnels = owner.tunnels;
                            let drained = !tunnels || stream.tunnel_index < 0
                                || stream.tunnel_index >= tunnels.slots.len
                                || (tunnel_ring_empty(tunnels.slots[stream.tunnel_index].ds_to_us)
                                && tunnels.slots[stream.tunnel_index].us_write_shutdown);
                            if drained {
                                h2_complete_request(owner, session, offer.stream, driver, turn.hooks,
                                    TransferOutcome.Delivered, O);
                            }
                        }
                    } else {
                        h2_stream_end(owner.streams, session.streams, offer.stream, false);
                        h2_release_permits(session, request);
                    }
                } else if stream.phase == H2StreamPhase.HalfClosedRemote {
                    h2_complete_request(owner, session, offer.stream, driver, turn.hooks, TransferOutcome.Delivered, O);
                } else {
                    h2_stream_end(owner.streams, session.streams, offer.stream, false);
                    h2_release_permits(session, request);
                    request.discard_body = true;
                    request.stream_input = false;
                    h2_update_stream_credit(session, stream, request);
                }
            } else {
                h2_mark_ready(owner, session, offer.stream);
            }
        }
    }

fn h2_commit_control_progress(owner: H2OwnerStorage&, session: H2ConnectionState&, offer: H2WriteOffer&,
    now: i64) {
        if offer.bytes[3] == 7 {
            let advertised = http2_wire::settings_u32(offer.bytes[9..13]) & H2_MAX_CREDIT;
            session.last_goaway_stream_id = advertised;
        }
        if offer.bytes[3] == 7 && offer.bytes[13] == 0 && offer.bytes[14] == 0
            && offer.bytes[15] == 0 && offer.bytes[16] == 0 {
                if session.drain_phase == H2DrainPhase.AnnouncementQueued {
                    session.drain_announcement_ms = now;
                    session.drain_phase = H2DrainPhase.AnnouncementWait;
                } else if session.drain_phase == H2DrainPhase.FinalQueued {
                    session.drain_half_close_ms = now;
                    session.drain_phase = H2DrainPhase.HalfClosed;
                }
        }
        if offer.bytes[3] == 4 && (offer.bytes[4] & 1) == 0 {
            session.settings.local_settings_outstanding += 1;
        }
        if offer.bytes[3] == 8 {
            let id = http2_wire::settings_u32(offer.bytes[5..9]) & H2_MAX_CREDIT;
            let amount = http2_wire::settings_u32(offer.bytes[9..13]) & H2_MAX_CREDIT;
            if id == 0 {
                assert(h2_receive_commit(session.window, amount));
            } else {
                let key = h2_stream_find(owner.streams, session.streams.slot, session.generation, id);
                if key.slot >= 0 {
                    assert(h2_receive_commit(owner.streams.slots[key.slot].window, amount));
                }
            }
        }
    }

fn h2_read_ready<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    turn: H2Turn&, driver: D&) -> bool {
        if session.failed {
            return true;
        }
        if connection.staged_read >= connection.staged_bytes {
            let result = connection_read(connection, turn.staging);
            if result.status == silly_transport::IoStatus.Ready {
                connection.staged_bytes = result.count;
                connection.staged_read = 0;
                connection.staged_ms = turn.now;
                if result.count > 0 {
                    connection.active_ms = turn.now;
                }
            } else {
                return result.status == silly_transport::IoStatus.WouldBlock
                    || result.status == silly_transport::IoStatus.Interrupted;
            }
        }
        var frames = 0;
        var bytes = 0;
        while connection.staged_read < connection.staged_bytes && frames < 16
            && bytes < turn.options.work_bytes_per_turn && session.control_count < H2_CONTROL_CAP - 4
            && !session.failed {
                let last = min(connection.staged_bytes,
                    connection.staged_read + turn.options.work_bytes_per_turn - bytes);
                if session.decoder.header_used == 0 && session.decoder.payload_used == 0 && server_timing_any(driver) {
                    session.frame_started_ms = if connection.staged_ms >= 0 {
                        connection.staged_ms
                    } else {
                        turn.now
                    };
                }
                let result = http2_wire::read_frame(session.decoder, turn.staging[connection.staged_read..last]);
                connection.staged_read += result.consumed_bytes;
                bytes += result.consumed_bytes;
                if result.error == http2_wire::FrameError.NeedMore {
                    break;
                }
                if result.error != http2_wire::FrameError.None {
                    h2_fail(session, h2_frame_error_code(result.error));
                    break;
                }
                frames += 1;
                h2_handle_frame(owner, session, connection, result.frame, turn, driver, H, E, O);
        }
        return true;
    }

fn service_h2_connection<D, H, E, O>(owner: H2OwnerStorage&, connection: Connection&, turn: H2Turn&,
    driver: D&) {
        let session .= owner.connections[connection.slot];
        h2_drain_tick(session, turn.now);
        h2_queue_drain_control(session);
        let live = session.live_keys;
        for key in live {
            if owner.requests[key.slot].cancelled {
                h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Cancelled, O);
            }
        }
        if (turn.events & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
            h2_close_connection(owner, connection, driver, turn.hooks, O);
            return;
        }
        h2_delay_tick(session, turn.now);
        h2_dispatch_pending(owner, session, turn, driver, H, E, O);
        let writing = connection.tls_operation == 2;
        let read_wants_write = connection.tls_operation == 1 && connection.tls_want == silly_transport::WRITE;
        if !writing && !session.failed && (connection.staged_read < connection.staged_bytes
            || (turn.events & silly_transport::READ) != 0 || read_wants_write
            || (connection.tls_session != 0 && connection.tls_want == 0
            && silly_transport::silly_native_tls_pending(connection.tls_provider, connection.tls_session) > 0))
            && !h2_read_ready(owner, session, connection, turn, driver, H, E, O) {
                h2_close_connection(owner, connection, driver, turn.hooks, O);
                return;
        }
        h2_dispatch_pending(owner, session, turn, driver, H, E, O);
        h2_tunnel_pump(owner, session, connection, turn, driver, O);
        if connection.tls_operation == 1 && connection.tls_want == silly_transport::WRITE {
            h2_update_server_work_wait(owner, session, connection, turn.now);
            return;
        }
        if h2_output_ready(owner, session, turn.hooks.throttle_h2, turn.now) || session.failed {
            if !h2_write_ready(owner, session, connection, turn, driver, O) {
                h2_close_connection(owner, connection, driver, turn.hooks, O);
                return;
            }
        }
        if !h2_output_ready(owner, session, turn.hooks.throttle_h2, turn.now) {
            session.write_progress_ms = -1;
        }
        h2_update_server_work_wait(owner, session, connection, turn.now);
    }

fn h2_executor_waiting(owner: H2OwnerStorage&, session: H2ConnectionState&) -> bool {
    for key in session.live_keys {
        if key.slot >= 0 && key.slot < owner.requests.len && h2_stream_current(owner.streams, key) {
            let request .= owner.requests[key.slot];
            if request.completion.execution == ExecutionOutcome.Queued {
                return true;
            }
        }
    }
    return false;
}

fn h2_update_server_work_wait(owner: H2OwnerStorage&, session: H2ConnectionState&,
    connection: Connection&, now: i64) {
        let blocked = !h2_peer_waiting(owner, session)
            && (h2_pending_ready(owner, session) || (h2_delay_active(session) && session.pending_keys.len > 0)
            || h2_executor_waiting(owner, session));
        if session.server_work_blocked && !blocked {
            // Server-owned work ended. Start a fresh peer-idle interval only
            // once the connection returns to waiting on its peer.
            connection.active_ms = now;
        }
        session.server_work_blocked = blocked;
    }
