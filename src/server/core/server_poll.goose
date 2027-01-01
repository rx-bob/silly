namespace silly;

import src.http2.session.admission.delay;
import src.http2.session.connection;
import src.http2.session.drain.lifecycle;
import src.http2.session.drain.types;
import src.http3.session.driver;
import src.observability.status.snapshot;
import src.policy.throttle_response.throttle_h1;
import src.policy.throttle_response.throttle_h2;
import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.core.server_loop;
import src.server.core.server_options;
import src.tunnel.connect.connect_dialer;
import src.tunnel.tunnel_io;
import src.tunnel.tunnel_types;

fn prepare_poll(storage: ServerStorage&, listener: silly_transport::Descriptor, wake: silly_transport::Descriptor) {
    storage.fds[0] = listener.fd;
    storage.interests[0] = if available_connection(storage.connections) >= 0 {
        silly_transport::READ
    } else {
        0
    };
    storage.fds[1] = wake.fd;
    storage.interests[1] = silly_transport::READ;
    if storage.connections.len == 0 {
        return;
    }
    let tunnel_base = tunnel_poll_base(storage);
    for slot_index in storage.tunnels.slots.len {
        storage.fds[tunnel_base + slot_index] = -1;
        storage.interests[tunnel_base + slot_index] = 0;
    }
    let staging_capacity = storage.staging.len / storage.connections.len;
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        connection.poll_generation = connection.generation;
        storage.fds[index + 2] = connection.socket.fd;
        if connection.phase == ConnectionPhase.Tunnel {
            let slot_index = connection.tunnel_slot;
            if slot_index >= 0 && slot_index < storage.tunnels.slots.len {
                let slot .= storage.tunnels.slots[slot_index];
                storage.interests[index + 2] = tunnel_ds_interest(connection, slot);
                storage.fds[tunnel_base + slot_index] = slot.upstream.fd;
                storage.interests[tunnel_base + slot_index] = tunnel_us_interest(slot);
            } else {
                storage.interests[index + 2] = 0;
            }
            continue;
        }
        storage.interests[index + 2] = h1_throttle_poll_interest(storage.hooks, connection,
            connection_poll_interest(connection, staging_capacity));
        if connection.h2_active {
            let session .= storage.http2.connections[index];
            storage.interests[index + 2] = if !session.failed && session.control_count < H2_CONTROL_CAP - 4 {
                silly_transport::READ
            } else {
                0
            };
            if h2_output_ready(storage.http2, session, storage.hooks.throttle_h2) {
                storage.interests[index + 2] |= silly_transport::WRITE;
            }
            for key in session.live_keys {
                if !h2_stream_current(storage.http2.streams, key) {
                    continue;
                }
                let stream .= storage.http2.streams.slots[key.slot];
                if stream.mode == H2StreamMode.Tunnel && stream.tunnel_index >= 0
                    && stream.tunnel_index < storage.tunnels.slots.len {
                        let slot .= storage.tunnels.slots[stream.tunnel_index];
                        if slot.active {
                            storage.fds[tunnel_base + stream.tunnel_index] = slot.upstream.fd;
                            storage.interests[tunnel_base + stream.tunnel_index] = tunnel_us_interest(slot);
                        }
                }
            }
        }
        if connection.tls_session != 0 && connection.tls_want != 0
            && !(connection.tls_operation == 1 && connection.tls_want == silly_transport::READ
            && (connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Continue
            || executing_interim_write_interest(connection) != 0 || connection.h2_active)) {
                storage.interests[index + 2] = connection.tls_want;
        }
    }
}

fn connection_poll_interest(connection: Connection&, staging_capacity: i64) -> i32 {
    return match connection.phase {
        Free => {
            0
        },
        ProxyHeader => {
            silly_transport::READ
        },
        Handshake => {
            if connection.tls_want != 0 {
                connection.tls_want
            } else {
                silly_transport::READ
            }
        },
        Closing => {
            if connection.tls_want != 0 {
                connection.tls_want
            } else {
                silly_transport::WRITE
            }
        },
        Reading => {
            silly_transport::READ
        },
        ReadingBody => {
            silly_transport::READ
        },
        Continue => {
            silly_transport::WRITE
        },
        Writing => {
            silly_transport::WRITE
        },
        Executing => {
            let interim = executing_interim_write_interest(connection);
            if interim != 0 {
                interim
            } else if connection.staged_bytes - connection.staged_read < staging_capacity {
                silly_transport::READ
            } else {
                0
            }
        },
        Tunnel => {
            0
        },
    };
    connect_dialer_prepare_poll(storage.tunnels.connect_dialer, storage.fds, storage.interests);
}

fn input_pending(connection: Connection&) -> bool {
    return (connection.tls_session != 0 && connection.tls_want == 0
        && (connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody)
        && silly_transport::silly_native_tls_pending(connection.tls_provider, connection.tls_session) > 0)
        || connection.stream_dispatch_pending && connection.phase == ConnectionPhase.ReadingBody
        || (!connection.h2_detecting
        && (connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody)
        && connection.staged_read < connection.staged_bytes);
}

fn tunnel_poll_base(storage: ServerStorage&) -> i64 {
    return if storage.tunnel_poll_base > 0 {
        storage.tunnel_poll_base
    } else {
        2 + storage.connections.len
    };
}

fn register_http3_poll_fd(storage: ServerStorage&, http3_fd: i32) {
    if http3_fd < 0 {
        return;
    }
    let h3_idx = tunnel_poll_base(storage) + storage.tunnels.slots.len + storage.tunnels.connect_dialer.poll_cap;
    if h3_idx < storage.fds.len {
        storage.fds[h3_idx] = http3_fd;
        storage.interests[h3_idx] = silly_transport::READ;
    }
}

fn server_poll_timeout(storage: ServerStorage&, options: ServerOptions) -> i32 {
    var empty_h3 = http3::H3OwnerStorage {
    };
    return server_poll_timeout_with_h3(storage, options, empty_h3);
}

fn server_poll_timeout_with_h3(storage: ServerStorage&, options: ServerOptions,
    h3_owner: http3::H3OwnerStorage&) -> i32 {
        let clock = silly_transport::monotonic_ms();
        if clock.status != silly_transport::IoStatus.Ready {
            return 0;
        }
        return server_poll_deadline_with_h3(storage, options, h3_owner, clock.count);
    }

fn server_poll_deadline(storage: ServerStorage&, options: ServerOptions, now: i64) -> i32 {
    var empty_h3 = http3::H3OwnerStorage {
    };
    return server_poll_deadline_with_h3(storage, options, empty_h3, now);
}

fn clamp_connect_wait(storage: ServerStorage&, now: i64, timeout: i64) -> i64 {
    let connect_wait = connect_dialer_wait_ms(storage.tunnels.connect_dialer, now);
    if connect_wait >= 0 && (timeout < 0 || connect_wait < timeout) {
        return connect_wait;
    }
    return timeout;
}

fn server_poll_deadline_with_h3(storage: ServerStorage&, options: ServerOptions,
    h3_owner: http3::H3OwnerStorage&, now: i64) -> i32 {
        if storage.service_pending {
            return 0;
        }
        var timeout: i64 = options.poll_timeout_ms;
        for index in storage.connections.len {
            let connection .= storage.connections[index];
            if connection.phase == ConnectionPhase.Free {
                continue;
            }
            if owner_input_pending(storage, index) || now < connection.active_ms {
                return 0;
            }
            timeout = min(timeout, server_connection_wait_ms(storage, options, index, now));
        }
        if options.http3_config != 0 {
            timeout = http3::h3_driver_next_poll_timeout_ms(h3_owner, timeout as i32, now);
        }
        return status_wait(storage, now, clamp_connect_wait(storage, now, timeout)) as i32;
    }

fn h2_executor_deadline(owner: H2OwnerStorage&, session: H2ConnectionState&) -> i64 {
    var deadline = -1;
    for key in session.live_keys {
        if key.slot < 0 || key.slot >= owner.requests.len || !h2_stream_current(owner.streams, key) {
            continue;
        }
        let request .= owner.requests[key.slot];
        if request.completion.execution == ExecutionOutcome.Queued && request.execution_deadline >= 0
            && (deadline < 0 || request.execution_deadline < deadline) {
                deadline = request.execution_deadline;
        }
    }
    return deadline;
}

fn server_connection_timeout(storage: ServerStorage&, options: ServerOptions, index: i64,
    now: i64) -> TimeoutKind {
        return server_connection_timeout_with_work(storage, options, index, now, false);
    }

fn server_connection_timeout_with_work(storage: ServerStorage&, options: ServerOptions, index: i64,
    now: i64, server_work: bool) -> TimeoutKind {
        let connection .= storage.connections[index];
        if connection.phase == ConnectionPhase.Tunnel {
            return if tunnel_expired(storage.tunnels, connection, options.tunnel.io_timeout_ms, now) {
                TimeoutKind.Idle
            } else {
                TimeoutKind.None
            };
        }
        let ordinary = connection_timeout(connection, options, now);
        if ordinary != TimeoutKind.None || !connection.h2_active {
            return ordinary;
        }
        let session .= storage.http2.connections[index];
        h2_drain_tick(session, now);
        h2_delay_tick(session, now);
        if session.drain_phase == H2DrainPhase.Expired {
            return TimeoutKind.Drain;
        }
        if session.write_progress_ms >= 0 && h2_output_ready(storage.http2, session)
            && timeout_elapsed(now, session.write_progress_ms, options.write_timeout_ms) {
                return TimeoutKind.Write;
        }
        if session.drain_phase == H2DrainPhase.AnnouncementPending
            || session.drain_phase == H2DrainPhase.AnnouncementQueued
            || session.drain_phase == H2DrainPhase.FinalPending
            || session.drain_phase == H2DrainPhase.FinalQueued {
                return TimeoutKind.None;
        }
        let peer_waiting = h2_peer_waiting(storage.http2, session);
        if session.drain_phase != H2DrainPhase.Open && !peer_waiting {
            return TimeoutKind.None;
        }
        if !peer_waiting && (server_work || session.server_work_blocked
            || h2_pending_ready(storage.http2, session) || (h2_delay_active(session) && session.pending_keys.len > 0)
            || h2_executor_deadline(storage.http2, session) >= 0) {
                return TimeoutKind.None;
        }
        return if timeout_elapsed(now, connection.active_ms, connection.http2_limits.idle_timeout_ms) {
            TimeoutKind.Idle
        } else {
            TimeoutKind.None
        };
    }

fn server_connection_wait_ms(storage: ServerStorage&, options: ServerOptions, index: i64,
    now: i64) -> i64 {
        return server_connection_wait_ms_with_work(storage, options, index, now, false);
    }

fn server_connection_wait_ms_with_work(storage: ServerStorage&, options: ServerOptions, index: i64,
    now: i64, server_work: bool) -> i64 {
        let connection .= storage.connections[index];
        if connection.phase == ConnectionPhase.Tunnel {
            return tunnel_wait_ms(storage.tunnels, connection, options.tunnel.io_timeout_ms,
                options.poll_timeout_ms, now);
        }
        if !connection.h2_active {
            let base_wait = connection_wait_ms(connection, options, now);
            let tw = h1_throttle_wait_ms(storage.hooks, connection, now);
            return if tw >= 0 && tw < base_wait {
                tw
            } else {
                base_wait
            };
        }
        let session .= storage.http2.connections[index];
        if h2_pending_ready(storage.http2, session) {
            return 0;
        }
        var wait: i64 = options.poll_timeout_ms;
        let h2_tw = h2_throttle_session_wait_ms(storage.http2, session, storage.hooks.throttle_h2, now);
        if h2_tw >= 0 {
            wait = min(wait, h2_tw);
        }
        let delay_wait = h2_delay_wait(session, now);
        if delay_wait >= 0 {
            wait = min(wait, delay_wait);
        }
        if session.drain_phase == H2DrainPhase.AnnouncementWait {
            wait = min(wait, timeout_remaining(now, session.drain_announcement_ms, H2_DRAIN_ANNOUNCEMENT_MS));
        }
        if session.drain_phase == H2DrainPhase.HalfClosed && session.limits.graceful_shutdown_timeout_ms > 0 {
            wait = min(wait, timeout_remaining(now, session.drain_half_close_ms,
                session.limits.graceful_shutdown_timeout_ms));
        }
        let execution_deadline = h2_executor_deadline(storage.http2, session);
        if execution_deadline >= 0 {
            wait = min(wait, if now >= execution_deadline {
                0
            } else {
                execution_deadline - now
            });
        }
        let peer_waiting = h2_peer_waiting(storage.http2, session);
        if (session.drain_phase == H2DrainPhase.Open || peer_waiting)
            && (peer_waiting || (!server_work && !session.server_work_blocked
            && execution_deadline < 0 && !(h2_delay_active(session) && session.pending_keys.len > 0))) {
                wait = min(wait, timeout_remaining(now, connection.active_ms, connection.http2_limits.idle_timeout_ms));
        }
        if session.write_progress_ms >= 0 && h2_output_ready(storage.http2, session) {
            wait = min(wait, timeout_remaining(now, session.write_progress_ms, options.write_timeout_ms));
        }
        for key in session.live_keys {
            if !h2_stream_current(storage.http2.streams, key) {
                continue;
            }
            let stream .= storage.http2.streams.slots[key.slot];
            if stream.mode == H2StreamMode.Tunnel && stream.tunnel_index >= 0
                && stream.tunnel_index < storage.tunnels.slots.len {
                    let slot .= storage.tunnels.slots[stream.tunnel_index];
                    if slot.active {
                        wait = min(wait, timeout_remaining(now, slot.last_progress_ms, options.tunnel.io_timeout_ms));
                    }
            }
        }
        return wait;
    }

fn owner_input_pending(storage: ServerStorage&, index: i64) -> bool {
    let connection .= storage.connections[index];
    if connection.phase == ConnectionPhase.Tunnel {
        return tunnel_input_pending(storage.tunnels, connection);
    }
    if connection.h2_active {
        let session .= storage.http2.connections[index];
        for key in session.live_keys {
            if !h2_stream_current(storage.http2.streams, key) {
                continue;
            }
            let stream .= storage.http2.streams.slots[key.slot];
            if stream.mode == H2StreamMode.Tunnel && stream.tunnel_index >= 0
                && stream.tunnel_index < storage.tunnels.slots.len {
                    let slot .= storage.tunnels.slots[stream.tunnel_index];
                    if slot.active && slot.connect_phase == TunnelConnectPhase.Connected
                        && slot.us_tls_session != 0 && slot.us_tls_want == 0 && slot.us_read_armed
                        && !slot.us_eof && tunnel_ring_free(slot.us_to_ds) > 0
                        && silly_transport::silly_native_tls_pending(slot.us_tls_provider, slot.us_tls_session) > 0 {
                            return true;
                    }
            }
        }
        if h2_pending_ready(storage.http2, session) {
            return true;
        }
        if session.failed || session.control_count >= H2_CONTROL_CAP - 4
            || (connection.tls_operation == 2 && connection.tls_want != 0) {
                return false;
        }
    }
    return input_pending(connection);
}
