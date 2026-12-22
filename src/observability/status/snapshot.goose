namespace silly;

import std;

import src.observability.prometheus.options;
import src.observability.status.counters;
import src.observability.status.json;
import src.observability.status.options;
import src.observability.status.publication;
import src.observability.status.types;

fn status_row_before(left: StatusRow, right: StatusRow) -> bool {
    if left.owner != right.owner {
        return left.owner < right.owner;
    }
    if left.connection != right.connection {
        return left.connection < right.connection;
    }
    if left.generation != right.generation {
        return left.generation < right.generation;
    }
    return left.request < right.request;
}

fn status_insert_row(frame: StatusFrame&, row: StatusRow) {
    frame.total_rows = status_add(frame.total_rows, 1);
    var index = frame.rows.len;
    while index > 0 && status_row_before(row, frame.rows[index - 1]) {
        index -= 1;
    }
    if index >= STATUS_ROWS_MAX {
        return;
    }
    if frame.rows.len < STATUS_ROWS_MAX {
        frame.rows.push(row);
    }
    var end = frame.rows.len - 1;
    while end > index {
        frame.rows[end] = frame.rows[end - 1];
        end -= 1;
    }
    frame.rows[index] = row;
}

fn status_project(frame: StatusFrame&, storage: ServerStorage&, options: ServerOptions,
    source: StatusSource&, now: i64) {
        source.work.samples = status_add(source.work.samples, 1);
        let sequence = status_add(frame.sequence, 1);
        frame = StatusFrame {
            epoch: source.epoch,
            owner: source.owner,
            sequence: sequence,
            sampled: now,
            ..
        };
        let main = (source.modules & STATUS_MAIN) != 0;
        let rows = (source.modules & STATUS_REQUESTS) != 0;
        let memory = (source.modules & STATUS_MEMORY) != 0;
        let ssl = (source.modules & STATUS_SSL) != 0;
        frame.counters = source.counters;
        if source.duration_stats && (source.modules & STATUS_DURATIONS) != 0 {
            frame.durations = source.durations;
        }
        if main {
            frame.connection_limit = options.connections_max;
            frame.handshake_limit = options.handshakes_max;
            frame.h2_pool_capacity = storage.http2.streams.slots.len;
            frame.h2_pool_used = storage.http2.streams.active;
            source.h2_pool_peak_sampled = max(source.h2_pool_peak_sampled, frame.h2_pool_used);
            frame.h2_pool_peak_sampled = source.h2_pool_peak_sampled;
        }
        if memory {
            let size = server_required_buffer_bytes(options);
            frame.server_owned_bytes = size.bytes;
            frame.payload_capacity_bytes = storage.input.len + storage.head.len + storage.body.len
                + storage.request.len + storage.staging.len + storage.informational.len
                + storage.http2.request_payload.len + storage.http2.response_payload.len
                + storage.http2.informational_payload.len;
        }
        if main || rows || memory || ssl {
            status_project_connections(frame, storage, source, now);
        }
        if main || rows || memory {
            status_project_streams(frame, storage, source, now);
        }
    }

fn status_project_connections(frame: StatusFrame&, storage: ServerStorage&, source: StatusSource&, now: i64) {
    source.work.scanned_connections = status_add(source.work.scanned_connections, storage.connections.len);
    for index in storage.connections.len {
        status_connection(frame, storage, source, now, index);
    }
}

fn status_connection(frame: StatusFrame&, storage: ServerStorage&, source: StatusSource&, now: i64, index: i64) {
    let main = (source.modules & STATUS_MAIN) != 0;
    let rows = (source.modules & STATUS_REQUESTS) != 0;
    let memory = (source.modules & STATUS_MEMORY) != 0;
    let ssl = (source.modules & STATUS_SSL) != 0;
    let connection .= storage.connections[index];
    if connection.phase == ConnectionPhase.Free {
        return;
    }
    if main {
        frame.connections += 1;
    }
    if connection.phase == ConnectionPhase.Handshake {
        if main || ssl {
            frame.handshaking += 1;
        }
        return;
    }
    if (main || ssl) && connection.tls_session != 0 {
        frame.established += 1;
    }
    if connection.phase == ConnectionPhase.Closing {
        if main {
            frame.closing += 1;
        }
        return;
    }
    if connection.h2_active || connection.h2_upgrading {
        if main {
            frame.h2 += 1;
        }
        let session .= storage.http2.connections[index];
        if session.generation != connection.generation || !main {
            return;
        }
        status_session(frame, session, now);
        return;
    }
    if connection.h2_detecting {
        if main {
            frame.detecting += 1;
        }
        return;
    }
    if main {
        frame.h1 += 1;
    }
    if connection.completion_pending {
        if memory {
            frame.used_payload_bytes += connection.input_bytes + connection.request_bytes
                + connection.head_bytes + connection.body_bytes;
        }
        if rows {
            status_insert_row(frame, status_h1_row(source, connection, index, now));
        }
    }
}

fn status_h1_row(source: StatusSource&, connection: Connection&, index: i64, now: i64) -> StatusRow {
    return StatusRow {
        owner: source.owner,
        listener: connection.listener_id,
        connection: index,
        generation: connection.generation,
        request: connection.request_generation,
        route: connection.completion.route_id,
        phase: match connection.phase {
            Reading => 0,
            ReadingBody => 1,
            Continue => 2,
            Writing => 3,
            Executing => 4,
            _ => 5
        },
        age: status_request_age(source, index, false, connection.generation, connection.request_generation, now),
        ..
    };
}

fn status_project_streams(frame: StatusFrame&, storage: ServerStorage&, source: StatusSource&, now: i64) {
    let main = (source.modules & STATUS_MAIN) != 0;
    let rows = (source.modules & STATUS_REQUESTS) != 0;
    let memory = (source.modules & STATUS_MEMORY) != 0;
    source.work.scanned_streams = status_add(source.work.scanned_streams, storage.http2.streams.active_slots.len);
    for slot in storage.http2.streams.active_slots {
        let stream .= storage.http2.streams.slots[slot];
        let key = stream.key;
        if !h2_stream_current(storage.http2.streams, key) || key.connection_slot < 0
            || key.connection_slot >= storage.connections.len {
                continue;
        }
        let connection .= storage.connections[key.connection_slot];
        if connection.phase == ConnectionPhase.Free || (!connection.h2_active && !connection.h2_upgrading)
            || connection.generation != key.connection_generation {
                continue;
        }
        let session .= storage.http2.connections[key.connection_slot];
        if session.generation != key.connection_generation {
            continue;
        }
        let request .= storage.http2.requests[slot];
        if main {
            frame.h2_open += 1;
            if request.pending {
                frame.h2_pending += 1;
            }
            if request.running_permit {
                frame.h2_running += 1;
            }
            if request.streaming_permit {
                frame.h2_streaming += 1;
            }
            if session.drain_phase != H2DrainPhase.Open && session.drain_phase != H2DrainPhase.Expired {
                frame.drain_outstanding += 1;
            }
        }
        if memory {
            frame.used_payload_bytes += request.request_count + request.response_count;
        }
        if rows {
            status_insert_row(frame, StatusRow {
                owner: source.owner,
                listener: connection.listener_id,
                connection: key.connection_slot,
                generation: key.connection_generation,
                request: key.stream_id as u64,
                route: request.completion.route_id,
                protocol: 2,
                phase: if request.pending {
                    3
                } else if request.streaming_permit {
                    2
                } else if request.running_permit {
                    1
                } else {
                    0
                },
                age: status_request_age(source, slot, true, key.slot_generation, key.stream_id as u64, now),
                ..
            });
        }
    }
}

fn status_session(frame: StatusFrame&, session: H2ConnectionState&, now: i64) {
    if session.streams.active >= session.limits.max_streams {
        frame.h2_at_open_limit += 1;
    }
    if session.running_requests >= session.limits.max_running_requests {
        frame.h2_at_running_limit += 1;
    }
    if session.streaming_requests >= session.limits.max_streaming_requests {
        frame.h2_at_streaming_limit += 1;
    }
    if session.drain_phase == H2DrainPhase.Open || session.drain_phase == H2DrainPhase.Expired {
        return;
    }
    frame.drain_oldest_ms = max(frame.drain_oldest_ms, status_age(now, session.drain_requested_ms));
    if session.drain_phase == H2DrainPhase.HalfClosed {
        frame.drain_half_closed += 1;
    } else if session.drain_phase == H2DrainPhase.FinalPending || session.drain_phase == H2DrainPhase.FinalQueued {
        frame.drain_final += 1;
    } else {
        frame.drain_announcement += 1;
    }
}

fn status_tick(storage: ServerStorage&, options: ServerOptions, now: i64, draining: bool = false) {
    let source = storage.hooks.status_source;
    guard source else {
        return;
    }
    source.now = now;
    let local .= source.frames[source.owner];
    let force = draining && !source.draining;
    source.draining = source.draining || draining;
    if local.sampled < 0 || force || status_age(now, local.sampled) >= STATUS_PERIOD_MS {
        status_project(local, storage, options, source, now);
        status_publish(source);
    }
    status_receive(source);
}

fn status_wait(storage: ServerStorage&, now: i64, timeout: i64) -> i64 {
    let source = storage.hooks.status_source;
    guard source else {
        return timeout;
    }
    let last = source.frames[source.owner].sampled;
    return min(timeout, max(0, STATUS_PERIOD_MS - status_age(now, last)));
}

fn status_storage_demand(options: ServerOptions, h2_slots: i64) -> StatusStorageDemand {
    if options.status_modules == 0 && !options.status_duration_stats {
        return StatusStorageDemand {
        };
    }
    let ages = options.status_duration_stats || (options.status_modules & STATUS_REQUESTS) != 0;
    return StatusStorageDemand {
        sources: 1,
        h1_ages: if ages {
            options.connections_max
        } else {
            0
        },
        h2_ages: if ages {
            h2_slots
        } else {
            0
        },
        h1_phases: if options.status_duration_stats {
            options.connections_max
        } else {
            0
        },
        h2_phases: if options.status_duration_stats {
            h2_slots
        } else {
            0
        },
        prometheus_tables: if (options.status_modules & STATUS_PROMETHEUS) != 0 {
            1
        } else {
            0
        },
    };
}
