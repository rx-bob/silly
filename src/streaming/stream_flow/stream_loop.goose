namespace silly;

import std;

import src.observability.status.snapshot;
import src.server.io.server_buffers;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_deadlines;
import src.streaming.core.stream_driver;
import src.streaming.core.stream_input;
import src.streaming.stream_flow.stream_transport;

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
            timeout = min(timeout, max(0, slot.prefix_poll_at - now));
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
        if connection.tls_operation != 2 {
            timeout = min(timeout, stream_wait_ms(slot.producer, now));
        }
        if terminal(slot.producer.continuation) && connection.head_sent == connection.head_bytes
            && (!slot.ending || slot.cursor.status == WireStatus.Complete) {
            timeout = 0;
        }
    }
    return status_wait(storage, now, min(timeout, h2_stream_poll(storage, options, driver, now)))as i32;
}

fn stream_server_loop<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor,
    driver: StreamDriver<R, A, S> & ) -> ServerResult {
    var draining = false;
    var active_listeners = copy_stream_listener_set(listeners);
    var active_wake = wake;
    while !draining || direct_h2_remaining(storage.connections) {
        if storage.hooks.failure != HookResult.Ok {
            return hook_server_result(storage.hooks);
        }
        let before = silly_transport::monotonic_ms();
        if before.status != silly_transport::IoStatus.Ready {
            return ServerResult {
                ok: false,
                error: ServerError.Clock,
                message: "clock failed",
                ..
            };
        }
        prepare_poll(storage, active_listeners[0], active_wake);
        prepare_stream_listener_set(storage, active_listeners, options, draining);
        let timeout = stream_poll(storage, options, driver, before.count);
        let result = silly_transport::poll(storage.fds, storage.interests, storage.events, timeout);
        if result.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        if result.status != silly_transport::IoStatus.Ready {
            return ServerResult {
                ok: false,
                error: ServerError.Poll,
                message: "poll failed",
                ..
            };
        }
        let clock = silly_transport::monotonic_ms();
        if clock.status != silly_transport::IoStatus.Ready {
            return ServerResult {
                ok: false,
                error: ServerError.Clock,
                message: "clock failed",
                ..
            };
        }
        if !draining && storage.events[1] != 0 {
            draining = true;
            for index in active_listeners.len {
                active_listeners[index].fd = -1;
            }
            active_wake.fd = -1;
            cancel_h1_streams_for_drain(storage, driver, F, O);
            begin_direct_drain(storage, driver, clock.count, O);
            status_tick(storage, options, clock.count, true);
            continue;
        }
        if !draining {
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

fn copy_stream_listener_set(listeners: silly_transport::Descriptor[:]) -> silly_transport::Descriptor[..] {
    var active: silly_transport::Descriptor[..] = [..listeners.len];
    active.resize(listeners.len, silly_transport::Descriptor {
        });
    for index in listeners.len {
        active[index] = listeners[index];
    }
    return active;
}

fn prepare_stream_listener_set(storage: ServerStorage&, active: silly_transport::Descriptor[:],
    options: ServerOptions, draining: bool) {
    for index in active.len {
        let poll_index = if index == 0 {
            0
        } else {
            storage.connections.len + 1 + index
        };
        storage.fds[poll_index] = active[index].fd;
        storage.interests[poll_index] = if !draining && available_connection(storage.connections) >= 0 {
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
    let attempts = accept_stream_listener_set(storage, options, listeners, now);
    return attempts;
}

fn stream_listener_set_failed(storage: ServerStorage&, listeners: silly_transport::Descriptor[:]) -> bool {
    for index in listeners.len {
        let poll_index = if index == 0 {
            0
        } else {
            storage.connections.len + 1 + index
        };
        if (storage.events[poll_index] & (silly_transport::ERROR | silly_transport::CLOSED)) != 0 {
            return true;
        }
    }
    return false;
}

fn accept_stream_listener_set(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], now: i64) -> ServerResult {
    var attempt_count: i64 = 0;
    var scanned: i64 = 0;
    var cursor = storage.listener_cursor % listeners.len;
    var made_attempt = false;
    var blocked: bool[..] = [..listeners.len];
    blocked.resize(listeners.len, false);
    while attempt_count < options.accepts_per_turn && available_connection(storage.connections) >= 0 {
        if scanned == listeners.len {
            if !made_attempt {
                break;
            }
            scanned = 0;
            made_attempt = false;
        }
        let index = (cursor + scanned) % listeners.len;
        let poll_index = if index == 0 {
            0
        } else {
            storage.connections.len + 1 + index
        };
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
                made_attempt = true;
                cursor = (index + 1) % listeners.len;
                storage.listener_cursor = cursor;
            } else {
                blocked[index] = true;
            }
        }
        scanned += 1;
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
            && connection_timeout(connection, options, now) == TimeoutKind.None {
            continue;
        }
        if !slot.active && !slot.start.prefix_pending && events == 0 && !owner_input_pending(storage, index)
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
    let buffers = connection_buffers(storage, options, index);
    let events = storage.events[index + 2];
    let slot .= driver.slots[index];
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
                }, F);
        }
        if !was_writable && stream_wants_write(slot, connection) {
            connection.active_ms = now;
        }
    } else {
        read_executing(connection, buffers.staging, events, options.work_bytes_per_turn, error_destination(options));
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

fn stream_accept_ready(storage: ServerStorage&, options: ServerOptions,
    listener: silly_transport::Descriptor, now: i64) -> ServerResult {
    if (storage.events[0] & (silly_transport::ERROR | silly_transport::CLOSED)) != 0 {
        return ServerResult {
            ok: false,
            error: ServerError.Listen,
            message: "listener failed",
            ..
        };
    }
    if (storage.events[0] & silly_transport::READ) != 0 {
        let accepted = accept_connections(storage.connections, listener, options, now, storage.hooks.status_source);
        if accepted.status != silly_transport::IoStatus.Ready
            && accepted.status != silly_transport::IoStatus.WouldBlock
            && accepted.status != silly_transport::IoStatus.Interrupted {
            return ServerResult {
                ok: false,
                error: ServerError.Accept,
                message: "accept failed",
                ..
            };
        }
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn service_pending_prefix<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , now: i64) {
    let index = driver.current;
    let connection .= storage.connections[index];
    let slot .= driver.slots[index];
    let buffers = connection_buffers(storage, options, index);
    if !prefix_lookup_current(slot, connection.generation, connection.request_generation) {
        cancel_stream_slot(slot, F);
        return;
    }
    read_executing(connection, buffers.staging, storage.events[index + 2], options.work_bytes_per_turn,
        error_destination(options));
    if connection.phase == ConnectionPhase.Free {
        finish_pending_prefix_handler(connection, driver, storage.hooks, O);
        cancel_stream_slot(slot, F);
        connection.completion.execution = ExecutionOutcome.None;
        finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
        return;
    }
    if connection_timeout(connection, options, now) != TimeoutKind.None {
        finish_pending_prefix_handler(connection, driver, storage.hooks, O);
        connection.phase = ConnectionPhase.Writing;
        finish_stream_connection(driver, connection, storage.hooks, TransferOutcome.Cancelled, F, O);
        return;
    }
    if now < slot.prefix_poll_at {
        return;
    }
    let result = file_status(slot.start.prefix_file);
    if result.status == FileStatus.Pending {
        slot.prefix_poll_at = now + 1;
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
    for index in storage.connections.len {
        if !storage.connections[index].h2_active {
            let connection .= storage.connections[index];
            let slot .= driver.slots[index];
            if prefix_lookup_current(slot, connection.generation, connection.request_generation) {
                finish_pending_prefix_handler(connection, driver, storage.hooks, O);
                connection.phase = ConnectionPhase.Writing;
            }
            cancel_stream_slot(slot, F);
        }
    }
}
