namespace silly;

import src.http2.hpack.hpack;
import src.http2.session.admission.delay;
import src.http2.session.connection;
import src.http2.session.frame.frame_data;
import src.http2.session.frame.priority;
import src.http2.session.requests;
import src.http2.session.responses;
import src.http2.wire.frames;
import src.http2.wire.settings;
import src.observability.status.counters;
import src.tunnel.tunnel_h2;

fn h2_reset_request<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, id: i64,
    error: i64, driver: D&, hooks: HookState&) {
        let key = h2_stream_find(owner.streams, session.streams.slot, session.generation, id);
        if error != 0 && error != 7 && error != 8
            && (key.slot < 0 || !owner.requests[key.slot].cancelled) {
                status_h2_reset(hooks.status_source);
        }
        if key.slot >= 0 {
            h2_complete_request(owner, session, key, driver, hooks, TransferOutcome.Cancelled, O);
        }
        if !h2_control_code(session, 3, id, error) {
            h2_fail(session, 2);
        }
    }

fn h2_deliver_request<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    turn: H2Turn&, driver: D&) {
        let stream .= owner.streams.slots[key.slot];
        let request .= owner.requests[key.slot];
        if request.timing.len > 0 && request.policy.server_timing != ServerTiming.Off {
            request.timing[0].body_ms = turn.now;
        }
        status_h2_phase(turn.hooks.status_source, key, StatusPhaseSample {
            phase: 2,
            stamp: if request.timing.len > 0 {
                request.timing[0].body_ms
            } else {
                -1
            },
            ..
        });
        if stream.mode == H2StreamMode.Tunnel {
            h2_tunnel_deliver_end(owner, session, key, turn, driver, O);
            return;
        }
        let head = h2_request_head(request.headers, session.limits.enable_connect_protocol);
        if head.has_length && head.parsed.content_length != request.request_received {
            h2_reset_request(owner, session, key.stream_id, 1, driver, turn.hooks, O);
            return;
        }
        if stream.phase == H2StreamPhase.HalfClosedLocal {
            h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Delivered, O);
            return;
        }
        h2_stream_end(owner.streams, session.streams, key, true);
        if !request.stream_dispatched && !request.pending
            && !h2_dispatch_request(owner, session, key, turn, driver, H, E, O) {
                h2_reset_request(owner, session, key.stream_id, 1, driver, turn.hooks, O);
        }
    }

struct H2DecodedBlock {
    id: i64,
    ended: bool,
    fields: hpack::HpackFields = hpack::HpackFields {
    },
}

fn h2_finish_block<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    turn: H2Turn&, driver: D&) {
        let id = session.block_stream;
        let ended = session.block_end;
        session.block_stream = 0;
        var decoded = H2DecodedBlock {
            id: id,
            ended: ended,
            ..
        };
        let result = hpack::decode(session.hpack, session.header_fragment, decoded.fields);
        session.header_fragment.clear();
        if result == hpack::HpackResult.FieldLimit {
            session.block_priority_error = false;
            if id > session.streams.highest {
                session.streams.highest = id;
            }
            h2_reset_request(owner, session, id, 11, driver, turn.hooks, O);
            return;
        }
        if result != hpack::HpackResult.Ok {
            h2_fail(session, 9);
            return;
        }
        if session.block_priority_error {
            session.block_priority_error = false;
            if id > session.streams.highest {
                session.streams.highest = id;
            }
            h2_reset_request(owner, session, id, 1, driver, turn.hooks, O);
            return;
        }
        let current = h2_stream_find(owner.streams, session.streams.slot, session.generation, id);
        if current.slot >= 0 {
            if !ended || (owner.streams.slots[current.slot].phase != H2StreamPhase.Open
                && owner.streams.slots[current.slot].phase != H2StreamPhase.HalfClosedLocal)
                || !h2_request_trailers(decoded.fields) {
                    h2_reset_request(owner, session, id, 1, driver, turn.hooks, O);
                    return;
            }
            h2_deliver_request(owner, session, current, turn, driver, H, E, O);
            return;
        }
        h2_open_request(owner, session, connection, decoded, turn, driver, H, E, O);
    }

fn h2_open_request<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    decoded: const H2DecodedBlock&, turn: H2Turn&, driver: D&) {
        let id = decoded.id;
        let ended = decoded.ended;
        if id <= session.streams.highest {
            h2_control_code(session, 3, id, 5);
            return;
        }
        if h2_drain_refuses(session, id) {
            session.streams.highest = id;
            status_refuse(turn.hooks);
            h2_control_code(session, 3, id, 7);
            return;
        }
        if h2_delay_active(session) && owner.streams.free_slots.len <= 1 {
            session.streams.highest = id;
            status_refuse(turn.hooks);
            h2_control_code(session, 3, id, 7);
            return;
        }
        let key = h2_stream_open(owner.streams, session.streams, connection.slot, connection.generation, id);
        if key.slot < 0 {
            status_refuse(turn.hooks);
            h2_control_code(session, 3, id, 7);
            return;
        }
        h2_drain_accept(session, id);
        h2_track_open(session, key);
        if session.initial_ack {
            owner.streams.slots[key.slot].window.receive = min(H2_INITIAL_CREDIT, session.limits.input_window_bytes);
        }
        let request .= owner.requests[key.slot];
        reset_h2_request_slot(request);
        request.headers = decoded.fields;
        h2_capture_request_start(turn.hooks, key, request, connection,
            driver_access_plan(driver).fields);
        h2_begin_timing(request, session, connection, key, turn, H2IngressTiming {
            enabled: server_timing_any(driver),
            bodyless: ended,
        });
        h2_observe_lease(owner, session, connection, key, turn.hooks);
        if !h2_prepare_request(request, connection, turn.options, driver) {
            h2_reset_request(owner, session, id, 1, driver, turn.hooks, O);
            return;
        }
        let early = !ended && (request.admission.status != 0 || request.policy.error != ResponseError.None
            || request.policy.method_not_allowed || request.policy.cors.early_status != 0);
        if early {
            request.discard_body = true;
        } else if !ended && request.expectation == 100 && !h2_continue_response(session, key) {
            h2_fail(session, 2);
            return;
        }
        let head_meta = h2_request_head(request.headers, session.limits.enable_connect_protocol);
        let is_connect = head_meta.parsed.method == "CONNECT";
        if (early || (request.admission.streamed && driver_streaming(driver)) || (!ended && is_connect))
            && !h2_dispatch_request(owner, session, key, turn, driver, !early && !is_connect, H, E, O) {
                h2_reset_request(owner, session, key.stream_id, 1, driver, turn.hooks, O);
                return;
        }
        if ended {
            h2_deliver_request(owner, session, key, turn, driver, H, E, O);
        }
    }

struct H2IngressTiming {
    enabled: bool,
    bodyless: bool,
}

fn h2_begin_timing(request: H2RequestSlot&, session: H2ConnectionState&, connection: Connection&,
    key: H2StreamKey, turn: H2Turn&, timing: H2IngressTiming) {
        let enabled = timing.enabled;
        let bodyless = timing.bodyless;
        status_h2_from_header(turn.hooks.status_source, connection, key);
        status_h2_phase(turn.hooks.status_source, key, StatusPhaseSample {
            phase: 1,
            stamp: if enabled {
                turn.now
            } else {
                -1
            },
            ..
        });
        if request.timing.len > 0 {
            request.timing[0].accepted_ms = connection.accepted_ms;
            request.timing[0].request_ms = session.block_started_ms;
            request.timing[0].head_ms = turn.now;
        }
        if bodyless && request.timing.len > 0 {
            request.timing[0].body_ms = request.timing[0].head_ms;
        }
    }

fn h2_handle_headers<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    frame: http2_wire::FrameView, turn: H2Turn&, driver: D&) {
        let header = frame.header;
        var start: i64 = 0;
        var end = frame.payload.len;
        if header.kind == 1 {
            if (header.stream_id & 1) == 0 {
                h2_fail(session, 1);
                return;
            }
            if header.stream_id > session.streams.highest {
                session.block_started_ms = if server_timing_any(driver) {
                    if session.frame_started_ms >= 0 {
                        session.frame_started_ms
                    } else {
                        turn.now
                    }
                } else {
                    -1
                };
                status_timing_begin(turn.hooks.status_source, connection.slot, false,
                    connection.generation, header.stream_id as u64, session.block_started_ms);
            }
            session.block_stream = header.stream_id;
            session.block_end = (header.flags & 1) != 0;
            if (header.flags & 8) != 0 {
                if frame.payload.len == 0 || frame.payload[0] >= frame.payload.len {
                    h2_fail(session, 1);
                    return;
                }
                start = 1;
                end -= frame.payload[0];
            }
            session.block_priority_error = false;
            if (header.flags & 32) != 0 {
                let prio = h2_decode_priority_fields(frame.payload[start..start + 5]);
                session.block_priority_error = prio.parent == header.stream_id as i64;
                start += 5;
            }
        }
        if start > end || end - start > session.header_fragment.cap - session.header_fragment.len {
            h2_fail(session, 9);
            return;
        }
        session.header_fragment.append(frame.payload[start..end]);
        if (header.flags & 4) != 0 {
            h2_finish_block(owner, session, connection, turn, driver, H, E, O);
        }
    }

fn h2_restore_connection_credit(session: H2ConnectionState&) {
    h2_receive_target(session.window, max(H2_INITIAL_CREDIT, session.limits.input_window_bytes), 0);
}

fn h2_handle_data<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&,
    frame: http2_wire::FrameView, turn: H2Turn&, driver: D&) {
        let id = frame.header.stream_id;
        if id > session.streams.highest || (id & 1) == 0 {
            h2_fail(session, 1);
            return;
        }
        if !h2_receive_connection_data(session.window, frame.payload.len) {
            h2_fail(session, 3);
            return;
        }
        let key = h2_stream_find(owner.streams, session.streams.slot, session.generation, id);
        if key.slot < 0 || (owner.streams.slots[key.slot].phase != H2StreamPhase.Open
            && owner.streams.slots[key.slot].phase != H2StreamPhase.HalfClosedLocal)
            || owner.requests[key.slot].cancelled
            || h2_tunnel_ds_eof(owner, owner.streams.slots[key.slot]) {
                h2_tunnel_restore_connection_credit(owner, session);
                if !h2_control_code(session, 3, id, 5) {
                    h2_fail(session, 2);
                }
                return;
        }
        let stream .= owner.streams.slots[key.slot];
        if !h2_receive_stream_data(stream.window, frame.payload.len) {
            h2_tunnel_restore_connection_credit(owner, session);
            h2_reset_request(owner, session, id, 3, driver, turn.hooks, O);
            return;
        }
        var start: i64 = 0;
        var end = frame.payload.len;
        if (frame.header.flags & 8) != 0 {
            if frame.payload.len == 0 || frame.payload[0] >= frame.payload.len {
                h2_fail(session, 1);
                return;
            }
            start = 1;
            end -= frame.payload[0];
        }
        let request .= owner.requests[key.slot];
        let amount = end - start;
        if stream.mode == H2StreamMode.Tunnel {
            request.request_received += amount;
            if !h2_tunnel_receive_data(owner, session, stream, frame.payload[start..end]) {
                h2_fail(session, 3);
                return;
            }
            if (frame.header.flags & 1) != 0 {
                h2_deliver_request(owner, session, key, turn, driver, H, E, O);
            }
            return;
        }
        let body = h2_request_payload(owner, key.slot);
        if amount > request.admission.cap - request.request_received {
            h2_tunnel_restore_connection_credit(owner, session);
            h2_reset_request(owner, session, id, 11, driver, turn.hooks, O);
            return;
        }
        request.request_received += amount;
        if !h2_stage_received_data(owner, request, stream, session, H2StageDataChunk {
            body: body,
            data: frame.payload[start..end],
            payload_bytes: frame.payload.len,
        }) {
            h2_fail(session, 2);
            return;
        }
        if (frame.header.flags & 1) != 0 {
            h2_deliver_request(owner, session, key, turn, driver, H, E, O);
        }
    }

fn h2_handle_window<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, frame: http2_wire::FrameView,
    driver: D&, hooks: HookState&) {
        let id = frame.header.stream_id;
        let amount = http2_wire::settings_u32(frame.payload) & H2_MAX_CREDIT;
        if id == 0 {
            if !h2_window_update(session.window, amount) {
                h2_fail(session, if amount == 0 {
                    1
                } else {
                    3
                });
            } else {
                h2_tunnel_sync_read_arm(owner, session);
                h2_refresh_connection(owner, session);
            }
            return;
        }
        if id > session.streams.highest || (id & 1) == 0 {
            h2_fail(session, 1);
            return;
        }
        let key = h2_stream_find(owner.streams, session.streams.slot, session.generation, id);
        if key.slot >= 0 && !h2_window_update(owner.streams.slots[key.slot].window, amount) {
            h2_reset_request(owner, session, id, if amount == 0 {
                1
            } else {
                3
            }, driver, hooks, O);
        } else if key.slot >= 0 {
            h2_tunnel_sync_read_arm(owner, session);
            h2_mark_ready(owner, session, key);
        }
    }

fn h2_apply_window_settings(owner: H2OwnerStorage&, session: H2ConnectionState&, payload: u8[:]) -> bool {
    for offset in payload.len / 6 {
        let start = offset * 6;
        if http2_wire::settings_u16(payload[start..start + 2]) != 4 {
            continue;
        }
        let next = http2_wire::settings_u32(payload[start + 2..start + 6]);
        for key in session.live_keys {
            if h2_stream_current(owner.streams, key)
                && !h2_window_rebase(owner.streams.slots[key.slot].window, session.streams.initial_send, next) {
                    return false;
            }
        }
        session.streams.initial_send = next;
    }
    h2_tunnel_sync_read_arm(owner, session);
    h2_refresh_connection(owner, session);
    return true;
}

fn h2_enforce_peer_headers<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, driver: D&,
    hooks: HookState&) {
        let keys = session.live_keys;
        for key in keys {
            let request .= owner.requests[key.slot];
            var interim_limited = false;
            for index in request.informational.block_index..request.informational.blocks {
                if request.informational.list_sizes[index] > session.settings.max_header_list_size {
                    interim_limited = true;
                }
            }
            if interim_limited || request.response_ready && ((!request.header_started
                && request.response_header_list > session.settings.max_header_list_size)
                || (request.terminal_bytes > 0
                && request.header_sent <= request.header_block.len - request.terminal_bytes
                && request.terminal_header_list > session.settings.max_header_list_size)) {
                    h2_reset_request(owner, session, key.stream_id, 11, driver, hooks, O);
            }
        }
    }

fn h2_handle_control_frame<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&,
    frame: http2_wire::FrameView, turn: H2Turn&, driver: D&) {
        let header = frame.header;
        let control = http2_wire::inspect_control_frame(header, frame.payload, session.settings);
        if control.connection_error {
            h2_fail(session, h2_frame_error_code(control.error));
        } else if control.acknowledge_settings {
            session.peer_settings = true;
            if !h2_apply_window_settings(owner, session, frame.payload) {
                h2_fail(session, 3);
            } else if !h2_control(session, 4, 1, 0, "") {
                h2_fail(session, 2);
            } else {
                session.settings.peer_settings_ack_pending -= 1;
                h2_enforce_peer_headers(owner, session, driver, turn.hooks, O);
            }
        } else if header.kind == 4 && (header.flags & 1) != 0 && !session.initial_ack {
            session.initial_ack = true;
            let initial = min(H2_INITIAL_CREDIT, session.limits.input_window_bytes);
            for key in session.live_keys {
                let stream .= owner.streams.slots[key.slot];
                h2_receive_rebase(stream.window, H2_INITIAL_CREDIT, initial);
                h2_update_stream_credit(session, stream, owner.requests[key.slot]);
            }
        } else if header.kind == 2 {
            h2_capture_priority_frame(turn.hooks, owner, session, header, frame.payload);
        } else if control.acknowledge_ping {
            if !h2_control(session, 6, 1, 0, control.ping_payload) {
                h2_fail(session, 2);
            }
        } else if control.reset_stream {
            if header.stream_id > session.streams.highest || (header.stream_id & 1) == 0 {
                h2_fail(session, 1);
            } else {
                let key = h2_stream_find(owner.streams, session.streams.slot, session.generation, header.stream_id);
                if key.slot >= 0 {
                    if !owner.requests[key.slot].cancelled {
                        status_peer_cancel(turn.hooks.status_source);
                    }
                    h2_delay_peer_cancel(session, owner.requests[key.slot], turn.now);
                    h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Cancelled, O);
                }
            }
        } else if control.goaway_received {
            session.streams.peer_goaway = true;
            session.peer_last_stream_id = min(session.peer_last_stream_id, control.goaway_last_stream_id);
            let live = session.live_keys;
            for key in live {
                if key.stream_id > session.peer_last_stream_id && h2_stream_current(owner.streams, key)
                    && owner.streams.slots[key.slot].mode == H2StreamMode.Tunnel {
                        h2_complete_request(owner, session, key, driver, turn.hooks, TransferOutcome.Cancelled, O);
                }
            }
        }
    }

fn h2_handle_frame<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    frame: http2_wire::FrameView, turn: H2Turn&, driver: D&) {
        let header = frame.header;
        if !session.peer_settings && (header.kind != 4 || (header.flags & 1) != 0) {
            h2_fail(session, 1);
            return;
        }
        if (session.block_stream != 0 && (header.kind != 9 || header.stream_id != session.block_stream))
            || (session.block_stream == 0 && header.kind == 9) {
                h2_fail(session, 1);
                return;
        }
        if header.kind == 0 {
            h2_handle_data(owner, session, frame, turn, driver, H, E, O);
        } else if header.kind == 1 || header.kind == 9 {
            h2_handle_headers(owner, session, connection, frame, turn, driver, H, E, O);
        } else if header.kind == 2 {
            let prio = h2_decode_priority_fields(frame.payload);
            if prio.parent == header.stream_id as i64 {
                h2_reset_request(owner, session, header.stream_id, 1, driver, turn.hooks, O);
            }
        } else if header.kind == 8 {
            h2_handle_window(owner, session, frame, driver, turn.hooks, O);
        } else {
            h2_handle_control_frame(owner, session, frame, turn, driver, O);
        }
    }
