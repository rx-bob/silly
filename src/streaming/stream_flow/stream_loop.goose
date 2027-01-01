namespace silly;

import std;

import src.observability.status.snapshot;
import src.policy.header_rewrite.header_rewrite;
import src.policy.throttle_response.throttle_h1;
import src.policy.throttle_response.throttle_h2;
import src.routing.reproxy.reproxy_buffered;
import src.routing.reproxy.reproxy_stream;
import src.server.io.server_buffers;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_deadlines;
import src.streaming.core.stream_driver;
import src.streaming.core.stream_input;
import src.streaming.stream_flow.admission;
import src.streaming.stream_flow.stream_transport;
import src.transport.listen_endpoints;
import src.tunnel.connect.connect_dialer;
import src.tunnel.connect.connect_dialer_types;
import src.tunnel.connect.connect_handler;

fn stream_poll<R, A, S>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) -> i32 {
        var timeout: i64 = if storage.service_pending {
            0
        } else {
            options.poll_timeout_ms
        };
        for index in storage.connections.len {
            let slot .= driver.slots[index];
            let connection .= storage.connections[index];
            if slot.start.prefix_pending {
                timeout = min(timeout, h1_prefix_poll_wait_ms(storage.tunnels, index, connection, slot, now));
            }
            if !slot.active {
                let server_timer = h2_stream_server_timer(storage, options, driver, index);
                timeout = min(timeout, server_connection_wait_ms_with_work(storage, options, index, now,
                    server_timer));
                if owner_input_pending(storage, index) {
                    timeout = 0;
                }
                continue;
            }
            timeout = min(timeout, stream_deadline(slot, connection, options, now));
            storage.interests[index + 2] = if stream_wants_write(slot, connection) {
                silly_transport::WRITE
            } else {
                0
            };
            if slot.input_enabled {
                if stream_wants_input(slot) && connection.staged_read == connection.staged_bytes
                    && !slot.input_eof && !body_terminal(connection.reader.status) {
                        storage.interests[index + 2] |= silly_transport::READ;
                }
                if stream_input_ready(slot, connection) {
                    timeout = 0;
                }

                if storage.interests[index + 2] == 0 {
                    storage.fds[index + 2] = -1;
                }
            } else if connection.staged_bytes - connection.staged_read < server_read_bytes(options) {
                storage.interests[index + 2] |= silly_transport::READ;
            }
            if connection.tls_operation == 2 || (connection.tls_operation == 1
                && connection.tls_want == silly_transport::WRITE) {
                    storage.interests[index + 2] = connection.tls_want;
            }
            let stream_throttled = !slot.deferred && connection.head_sent == connection.head_bytes
                && !slot.ending && connection.tls_operation != 2
                && h1_stream_throttle_paused(storage.hooks, connection);
            if stream_throttled {
                storage.interests[index + 2] &= ~silly_transport::WRITE;
                let tw = h1_stream_wait_ms(storage.hooks, connection, slot.fixed_remaining, now);
                if tw >= 0 {
                    timeout = min(timeout, tw);
                }
            }
            if connection.tls_operation != 2 && !stream_throttled {
                timeout = min(timeout, stream_wait_ms(slot.producer, now));
            }
            if terminal(slot.producer.continuation) && connection.head_sent == connection.head_bytes
                && (!slot.ending || slot.cursor.status == WireStatus.Complete) {
                    timeout = 0;
            } else if slot.compressor.active && terminal(slot.producer.continuation)
                && !slot.compressor.finished && slot.compressor.out_sent == slot.compressor.out_len {
                    timeout = 0;
            }
        }
        return status_wait(storage, now,
            min(clamp_connect_wait(storage, now, timeout), h2_stream_poll(storage, options, driver, now))) as i32;
    }

fn stream_server_loop<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor,
    driver: StreamDriver<R, A, S> & ) -> ServerResult {
        return controlled_stream_loop(storage, options, listeners, wake, false, driver, H, F, O);
    }

fn controlled_stream_loop<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor, managed: bool,
    driver: StreamDriver<R, A, S> & ) -> ServerResult {
        var control = StreamControl {
            channel: wake,
            managed: managed,
            ..
        };
        if managed {
            control.admission = StreamAdmission.Waiting;
            if !stream_admission_reply(wake, 'R') {
                return stream_control_failure();
            }
        }
        while true {
            let draining = control.admission == StreamAdmission.Draining;
            if draining && !managed_streams_remaining(storage.connections) {
                break;
            }
            if storage.hooks.failure != HookResult.Ok {
                return hook_server_result(storage.hooks);
            }
            let before = silly_transport::monotonic_ms();
            if before.status != silly_transport::IoStatus.Ready {
                return stream_loop_failure(ServerError.Clock, "clock failed");
            }
            prepare_poll(storage, listeners[0], control.channel);
            prepare_stream_listener_set(storage, listeners, control.admission != StreamAdmission.Accepting);
            var timeout = stream_poll(storage, options, driver, before.count);
            if draining && managed {
                if managed_drain_expired(before.count, control.deadline) {
                    cancel_h1_streams_for_drain(storage, driver, F, O);
                    break;
                }
                timeout = min(timeout as i64, control.deadline - before.count) as i32;
            }
            let result = silly_transport::poll(storage.fds, storage.interests, storage.events, timeout);
            if result.status == silly_transport::IoStatus.Interrupted {
                continue;
            }
            if result.status != silly_transport::IoStatus.Ready {
                return stream_loop_failure(ServerError.Poll, "poll failed");
            }
            let clock = silly_transport::monotonic_ms();
            if clock.status != silly_transport::IoStatus.Ready {
                return stream_loop_failure(ServerError.Clock, "clock failed");
            }
            connect_dialer_step(storage.tunnels.connect_dialer, storage.events, clock.count);
            if !draining && storage.events[1] != 0 {
                if !advance_stream_control(control, storage, options, driver, clock.count, F, O) {
                    return stream_control_failure();
                }
                continue;
            }
            if control.admission == StreamAdmission.Accepting {
                let accepted = stream_accept_ready_set(storage, options, listeners, clock.count);
                if !accepted.ok {
                    return accepted;
                }
            }
            status_tick(storage, options, clock.count, draining);
            service_stream_slots(storage, options, driver, clock.count, H, F, O);
            service_h2_stream_producers(storage, options, driver, clock.count, H, F, O);
        }
        return ServerResult {
            ok: true,
            ..
        };
    }

fn advance_stream_control<R, A, S, F, O>(control: StreamControl&, storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) -> bool {
        control.admission = if control.managed {
            receive_stream_admission(control.channel, control.admission)
        } else {
            StreamAdmission.Draining
        };
        if control.admission == StreamAdmission.Draining {
            control.channel.fd = -1;
            if control.managed {
                control.deadline = now + MANAGED_STREAM_DRAIN_MS;
                begin_managed_stream_drain(storage, driver, now, O);
            } else {
                cancel_h1_streams_for_drain(storage, driver, F, O);
                begin_direct_drain(storage, driver, now, O);
            }
            status_tick(storage, options, now, true);
        }
        return control.admission != StreamAdmission.Invalid;
    }

fn prepare_stream_listener_set(storage: ServerStorage&, active: silly_transport::Descriptor[:], draining: bool) {
    let can_accept = !draining && available_connection(storage.connections) >= 0;
    for index in active.len {
        let poll_index = stream_listener_poll_index(storage.connections.len, index);
        storage.fds[poll_index] = if draining {
            -1
        } else {
            active[index].fd
        };
        storage.interests[poll_index] = if can_accept {
            silly_transport::READ
        } else {
            0
        };
        storage.events[poll_index] = 0;
    }
}

fn stream_accept_ready_set(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], now: i64) -> ServerResult {
        if stream_listener_set_failed(storage, listeners) {
            return ServerResult {
                ok: false,
                error: ServerError.Listen,
                message: "listener failed",
                ..
            };
        }
        if available_connection(storage.connections) < 0 {
            return ServerResult {
                ok: true,
                ..
            };
        }
        return accept_stream_listener_set(storage, options, listeners, now);
    }

fn stream_listener_poll_index(connection_count: i64, listener_index: i64) -> i64 {
    if listener_index == 0 {
        return 0;
    }
    return connection_count + 1 + listener_index;
}

fn stream_listener_set_failed(storage: ServerStorage&, listeners: silly_transport::Descriptor[:]) -> bool {
    for index in listeners.len {
        let poll_index = stream_listener_poll_index(storage.connections.len, index);
        if (storage.events[poll_index] & (silly_transport::ERROR | silly_transport::CLOSED)) != 0 {
            return true;
        }
    }
    return false;
}

fn accept_stream_listener_set(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], now: i64) -> ServerResult {
        assert(listeners.len > 0);
        assert(listeners.len <= silly_transport::ENDPOINT_MAX);
        var attempt_count: i64 = 0;
        var scanned: i64 = 0;
        var cursor = storage.listener_cursor % listeners.len;
        var blocked: bool[silly_transport::ENDPOINT_MAX] = [false; silly_transport::ENDPOINT_MAX];
        while attempt_count < options.accepts_per_turn && available_connection(storage.connections) >= 0 {
            if scanned == listeners.len {
                break;
            }
            let index = cursor;
            cursor = (cursor + 1) % listeners.len;
            scanned += 1;
            let poll_index = stream_listener_poll_index(storage.connections.len, index);
            if !blocked[index] && (storage.events[poll_index] & silly_transport::READ) != 0 {
                var one = options;
                one.accepts_per_turn = 1;
                let result = accept_connections(storage.connections, listeners[index], one, now,
                    storage.hooks.status_source);
                if result.status != silly_transport::IoStatus.Ready
                    && result.status != silly_transport::IoStatus.WouldBlock
                    && result.status != silly_transport::IoStatus.Interrupted {
                        return ServerResult {
                            ok: false,
                            error: ServerError.Accept,
                            message: "accept failed",
                            system_error: result.error,
                            ..
                        };
                }
                if result.count > 0 {
                    attempt_count += result.count;
                    scanned = 0;
                    storage.listener_cursor = cursor;
                } else {
                    blocked[index] = true;
                }
            }
        }
        return ServerResult {
            ok: true,
            ..
        };
    }

fn service_stream_slots<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) {
        let start = storage.service_cursor;
        var serviced = 0;
        storage.service_pending = false;
        storage.http2.dispatches_left = options.dispatches_per_turn;
        for offset in storage.connections.len {
            if storage.hooks.failure != HookResult.Ok {
                return;
            }
            let index = (start + offset) % storage.connections.len;
            let connection .= storage.connections[index];
            h2_reap_stale(storage.http2, connection, index, driver, storage.hooks, O);
            if connection.phase == ConnectionPhase.Free {
                release_driver_reproxy(driver, index, -1);
                cancel_stream_slot(driver.slots[index], F);
                continue;
            }
            driver.current = index;
            let slot .= driver.slots[index];
            storage.events[index + 2] = owner_ready_event(connection, storage.events[index + 2]);
            let events = storage.events[index + 2];
            tls_observe_ready(connection, connection.poll_generation, events);
            let server_timer = h2_stream_server_timer(storage, options, driver, index);
            if slot.start.prefix_pending && now < slot.prefix_poll_at && events == 0
                && !h1_prefix_ready(storage.tunnels.connect_dialer, index, connection, slot, now)
                && connection_timeout(connection, options, now) == TimeoutKind.None {
                    continue;
            }
            let throttle_due = h1_throttle_due(storage.hooks, connection, now)
                || (connection.h2_active
                && h2_throttle_session_due(storage.http2, storage.http2.connections[index],
                storage.hooks.throttle_h2, now));
            if !slot.active && !slot.start.prefix_pending && events == 0 && !tunnel_ready_event(storage, index)
                && !owner_input_pending(storage, index) && !throttle_due
                && server_connection_timeout_with_work(storage, options, index, now, server_timer)
                == TimeoutKind.None {
                    continue;
            }
            if slot.active && events == 0 && !stream_input_ready(slot, connection)
                && stream_wait_ms(slot.producer, now) > 0
                && !terminal(slot.producer.continuation)
                && stream_timeout(slot, connection, options, now) == TimeoutKind.None {
                    continue;
            }
            if serviced >= options.dispatches_per_turn {
                storage.service_pending = true;
                return;
            }
            if slot.start.prefix_pending {
                service_pending_prefix(storage, options, driver, now, H, F, O);
            } else if slot.active {
                service_active_stream(storage, options, driver, now, F, O);
                if driver_has_pending_reproxy(driver) {
                    service_pending_reproxy(storage, options, driver, H, O);
                }
            } else {
                service_connection(storage, options, now, driver, index, server_timer, H, default_response_error, O);
                if slot.start.selected {
                    cancel_stream_slot(slot, F);
                }
            }
            serviced += 1;
            storage.service_cursor = (index + 1) % storage.connections.len;
        }
    }

fn service_active_stream<R, A, S, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) {
        let index = driver.current;
        let connection .= storage.connections[index];
        let buffers = connection_buffers(storage, options, index, header_rewrite_view(driver));
        let events = storage.events[index + 2];
        let slot .= driver.slots[index];
        connection.turn_ms = now;
        slot.input_stepped = false;
        if connection.tls_operation == 2 {
            service_stream(driver, connection, buffers, options, now, events, F, O);
            return;
        }
        if slot.input_enabled {
            if slot.input_started_ms < 0 {
                slot.input_started_ms = now;
            }
            let was_writable = stream_wants_write(slot, connection);
            if stream_timeout(slot, connection, options, now) == TimeoutKind.None
                && (slot.deferred || slot.framing == ResponseFraming.Chunked || slot.framing == ResponseFraming.Close
                || (slot.framing == ResponseFraming.Fixed && slot.fixed_remaining > 0)) {
                    var interim = InformationalOffer {
                        state: connection.informational,
                        bytes: connection.informational_bytes,
                        configured_fields: driver.lifecycle.plan.early_fields,
                        configured_bytes: driver.lifecycle.plan.bytes,
                        rewrite_early: header_rewrite_program(buffers.rewrite_plan, connection.rewrite_leaf,
                            HeaderRewritePhase.Early),
                    };
                    let offer: InformationalOffer? = if slot.deferred {
                        interim
                    } else {
                        null
                    };
                    read_stream_input(slot, connection, buffers, options, StreamInputTurn {
                        now: now,
                        events: events,
                        offer: offer,
                        capture: reproxy_input_capture(driver, connection, slot.deferred),
                    }, F);
            }
            if !was_writable && stream_wants_write(slot, connection) {
                connection.active_ms = now;
            }
        } else {
            read_executing(
                connection,
                buffers.staging,
                events,
                options.work_bytes_per_turn,
                error_destination(options),
            );
        }
        if connection.phase == ConnectionPhase.Free {
            finish_stream_connection(driver, connection, storage.hooks, TransferOutcome.Cancelled, F, O);
            return;
        }
        var serviced_events = events;
        if slot.input_enabled {
            serviced_events &= ~silly_transport::CLOSED;
            if (events & silly_transport::CLOSED) != 0 && stream_wants_write(slot, connection) {
                serviced_events |= silly_transport::WRITE;
            }
        }
        service_stream(driver, connection, buffers, options, now, serviced_events, F, O);
    }

fn service_pending_prefix<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) {
        let index = driver.current;
        let connection .= storage.connections[index];
        let slot .= driver.slots[index];
        let buffers = connection_buffers(storage, options, index, header_rewrite_view(driver));
        if !prefix_lookup_current(slot, connection.generation, connection.request_generation) {
            release_driver_reproxy(driver, index, -1);
            cancel_stream_slot(slot, F);
            return;
        }
        read_executing(connection, buffers.staging, storage.events[index + 2], options.work_bytes_per_turn,
            error_destination(options));
        if connection.phase == ConnectionPhase.Free {
            h1_cancel_connect_owner(storage.tunnels, index, connection);
            finish_pending_prefix_handler(connection, driver, storage.hooks, O);
            release_driver_reproxy(driver, index, -1);
            cancel_stream_slot(slot, F);
            connection.completion.execution = ExecutionOutcome.None;
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            return;
        }
        if connection_timeout(connection, options, now) != TimeoutKind.None {
            h1_cancel_connect_owner(storage.tunnels, index, connection);
            finish_pending_prefix_handler(connection, driver, storage.hooks, O);
            connection.phase = ConnectionPhase.Writing;
            finish_stream_connection(driver, connection, storage.hooks, TransferOutcome.Cancelled, F, O);
            return;
        }
        if !h1_prefix_ready(storage.tunnels.connect_dialer, index, connection, slot, now) {
            return;
        }
        slot.start.prefix_resume = true;
        connection.turn_ms = now;
        build_reply(connection, buffers, options, driver, H, default_response_error, O);
        if slot.start.selected {
            cancel_stream_slot(slot, F);
        }
    }

fn finish_pending_prefix_handler<R, A, S, O>(connection: Connection&, driver: StreamDriver<R, A, S> & ,
    hooks: HookState&) {
        connection.completion.handler_outcome = HandlerOutcome.Failed {
            error: ResponseError.Transport,
        };
        observe_server(driver, hooks, ServerEvent.HandlerFinished {
            completion: connection.completion,
        }, O);
    }

fn cancel_h1_streams_for_drain<R, A, S, F, O>(storage: ServerStorage&, driver: StreamDriver<R, A, S> & ) {
    connect_dialer_cancel_all(storage.tunnels.connect_dialer);
    for index in storage.connections.len {
        if !storage.connections[index].h2_active {
            let connection .= storage.connections[index];
            let slot .= driver.slots[index];
            if prefix_lookup_current(slot, connection.generation, connection.request_generation) {
                finish_pending_prefix_handler(connection, driver, storage.hooks, O);
                connection.phase = ConnectionPhase.Writing;
            }
            release_driver_reproxy(driver, index, -1);
            cancel_stream_slot(slot, F);
        }
    }
}
