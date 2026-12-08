namespace silly;

import std;

import src.observability.status.durations;
import src.observability.status.options;
import src.observability.status.types;

fn status_present(source: StatusSource&, id: i64) -> bool {
    let frame .= source.frames[id];
    let age = status_age(source.now, frame.sampled);
    return frame.epoch == source.epoch && age >= 0 && age <= STATUS_FRESH_MS && frame.sequence > 0;
}

fn status_sum(target: StatusFrame&, frame: const StatusFrame&, modules: i64) {
    if (modules & STATUS_MAIN) != 0 {
        target.connections = status_add(target.connections, frame.connections);
        target.h1 = status_add(target.h1, frame.h1);
        target.h2 = status_add(target.h2, frame.h2);
        target.handshaking = status_add(target.handshaking, frame.handshaking);
        target.established = status_add(target.established, frame.established);
        target.closing = status_add(target.closing, frame.closing);
        target.detecting = status_add(target.detecting, frame.detecting);
        target.connection_limit = status_add(target.connection_limit, frame.connection_limit);
        target.handshake_limit = status_add(target.handshake_limit, frame.handshake_limit);
        target.h2_open = status_add(target.h2_open, frame.h2_open);
        target.h2_running = status_add(target.h2_running, frame.h2_running);
        target.h2_streaming = status_add(target.h2_streaming, frame.h2_streaming);
        target.h2_pending = status_add(target.h2_pending, frame.h2_pending);
        target.h2_pool_capacity = status_add(target.h2_pool_capacity, frame.h2_pool_capacity);
        target.h2_pool_used = status_add(target.h2_pool_used, frame.h2_pool_used);
        target.h2_at_open_limit = status_add(target.h2_at_open_limit, frame.h2_at_open_limit);
        target.h2_at_running_limit = status_add(target.h2_at_running_limit, frame.h2_at_running_limit);
        target.h2_at_streaming_limit = status_add(target.h2_at_streaming_limit, frame.h2_at_streaming_limit);
        target.drain_announcement = status_add(target.drain_announcement, frame.drain_announcement);
        target.drain_final = status_add(target.drain_final, frame.drain_final);
        target.drain_half_closed = status_add(target.drain_half_closed, frame.drain_half_closed);
        target.drain_outstanding = status_add(target.drain_outstanding, frame.drain_outstanding);
        target.drain_oldest_ms = max(target.drain_oldest_ms, frame.drain_oldest_ms);
    }
    if (modules & STATUS_SSL) != 0 {
        if (modules & STATUS_MAIN) == 0 {
            target.handshaking = status_add(target.handshaking, frame.handshaking);
        }
        if (modules & STATUS_MAIN) == 0 {
            target.established = status_add(target.established, frame.established);
        }
        target.counters.h1_selected = status_add(target.counters.h1_selected, frame.counters.h1_selected);
        target.counters.h2_selected = status_add(target.counters.h2_selected, frame.counters.h2_selected);
        target.counters.failed = status_add(target.counters.failed, frame.counters.failed);
    }
    if (modules & STATUS_EVENTS) != 0 {
        target.counters.delivered = status_add(target.counters.delivered, frame.counters.delivered);
        target.counters.cancelled = status_add(target.counters.cancelled, frame.counters.cancelled);
        target.counters.generated_errors = status_add(target.counters.generated_errors,
            frame.counters.generated_errors);
        target.counters.generated_client_errors = status_add(target.counters.generated_client_errors,
            frame.counters.generated_client_errors);
        target.counters.generated_server_errors = status_add(target.counters.generated_server_errors,
            frame.counters.generated_server_errors);
        target.counters.generated_h2_resets = status_add(target.counters.generated_h2_resets,
            frame.counters.generated_h2_resets);
        target.counters.refused = status_add(target.counters.refused, frame.counters.refused);
        target.counters.peer_cancelled = status_add(target.counters.peer_cancelled, frame.counters.peer_cancelled);
    }
    if (modules & STATUS_MEMORY) != 0 {
        target.server_owned_bytes = status_add(target.server_owned_bytes, frame.server_owned_bytes);
        target.used_payload_bytes = status_add(target.used_payload_bytes, frame.used_payload_bytes);
        target.payload_capacity_bytes = status_add(target.payload_capacity_bytes, frame.payload_capacity_bytes);
    }
    if (modules & STATUS_REQUESTS) != 0 {
        target.total_rows = status_add(target.total_rows, frame.total_rows);
        for row in frame.rows {
            if target.rows.len < STATUS_ROWS_MAX {
                target.rows.push(row);
            }
        }
    }
    if (modules & STATUS_DURATIONS) != 0 {
        for index in STATUS_PHASE_COUNT {
            status_histogram_merge(target.durations[index], frame.durations[index]);
        }
    }
}

fn status_json_field(out: u8[>..]&, name: u8[:], value: i64) {
    format(out, ",\"", name, "\":", value);
}

fn status_seconds(out: u8[>..]&, value: i64) {
    format(out, value / 1000, ".");
    let fraction = value % 1000;
    if fraction < 100 {
        out.push(48);
    }
    if fraction < 10 {
        out.push(48);
    }
    format(out, fraction);
}

fn status_json_histogram(out: u8[>..]&, histogram: StatusHistogram) {
    format(out, "{\"count\":", histogram.count, ",\"min\":");
    status_seconds(out, histogram.minimum);
    format(out, ",\"max\":");
    status_seconds(out, histogram.maximum);
    format(out, ",\"p25\":");
    status_seconds(out, status_percentile(histogram, 25));
    format(out, ",\"p50\":");
    status_seconds(out, status_percentile(histogram, 50));
    format(out, ",\"p75\":");
    status_seconds(out, status_percentile(histogram, 75));
    format(out, ",\"p99\":");
    status_seconds(out, status_percentile(histogram, 99));
    out.push(125);
}

fn status_json(source: StatusSource&, modules: i64, out: u8[>..]&, cap: i64) -> bool {
    source.work.encodes = status_add(source.work.encodes, 1);
    var aggregate = StatusFrame {
    };
    status_json_coverage(out, source, aggregate, modules);
    if (modules & STATUS_MAIN) != 0 {
        status_json_main(out, aggregate, source);
    }
    if (modules & STATUS_REQUESTS) != 0 {
        status_json_requests(out, aggregate);
    }
    if (modules & STATUS_EVENTS) != 0 {
        status_json_events(out, aggregate);
    }
    if (modules & STATUS_DURATIONS) != 0 {
        status_json_durations(out, aggregate, source);
    }
    if (modules & STATUS_MEMORY) != 0 {
        status_json_memory(out, aggregate);
    }
    if (modules & STATUS_SSL) != 0 {
        status_json_ssl(out, aggregate);
    }
    out.push(125);
    return out.len <= min(cap, STATUS_BYTES_MAX);
}

fn status_json_coverage(out: u8[>..]&, source: StatusSource&, aggregate: StatusFrame&, modules: i64) {
    var present = 0;
    var age = 0;
    for id in source.expected {
        if status_present(source, id) {
            present += 1;
            let frame .= source.frames[id];
            age = max(age, status_age(source.now, frame.sampled));
            status_sum(aggregate, frame, modules);
        }
    }
    if present == 0 {
        age = -1;
    }
    format(out, "{\"version\":1,\"complete\":", if present == source.expected {
            "true"
        } else {
            "false"
        },
        ",\"owners_expected\":", source.expected, ",\"owners_present\":", present,
        ",\"age_ms\":", age, ",\"missing\":[");
    var first = true;
    for id in source.expected {
        if source.frames[id].sequence == 0 {
            if !first {
                out.push(44);
            }
            format(out, id);
            first = false;
        }
    }
    format(out, "],\"stale\":[");
    first = true;
    for id in source.expected {
        if source.frames[id].sequence > 0 && !status_present(source, id) {
            if !first {
                out.push(44);
            }
            format(out, id);
            first = false;
        }
    }
    format(out, "],\"samples\":[");
    first = true;
    for id in source.expected {
        let frame .= source.frames[id];
        if frame.sequence == 0 {
            continue;
        }
        if !first {
            out.push(44);
        }
        first = false;
        format(out, "{\"owner\":", id, ",\"age_ms\":", status_age(source.now, frame.sampled),
            ",\"sequence\":", frame.sequence, "}");
    }
    out.push(93);
}

fn status_json_main(out: u8[>..]&, aggregate: StatusFrame&, source: StatusSource&) {
    format(out, ",\"main\":{\"uptime_ms\":", max(0, status_age(source.now, source.started)));
    status_json_field(out, "connections", aggregate.connections);
    status_json_field(out, "h1", aggregate.h1);
    status_json_field(out, "h2", aggregate.h2);
    status_json_field(out, "handshaking", aggregate.handshaking);
    status_json_field(out, "closing", aggregate.closing);
    status_json_field(out, "detecting", aggregate.detecting);
    status_json_field(out, "workers", source.expected);
    status_json_field(out, "listeners", source.listener_count);
    status_json_field(out, "established", aggregate.established);
    status_json_field(out, "connection_limit", aggregate.connection_limit);
    status_json_field(out, "handshake_limit", aggregate.handshake_limit);
    status_json_field(out, "h2_open", aggregate.h2_open);
    status_json_field(out, "h2_running", aggregate.h2_running);
    status_json_field(out, "h2_streaming", aggregate.h2_streaming);
    status_json_field(out, "h2_pending", aggregate.h2_pending);
    status_json_field(out, "h2_pool_capacity", aggregate.h2_pool_capacity);
    status_json_field(out, "h2_pool_used", aggregate.h2_pool_used);
    status_json_field(out, "h2_at_open_limit", aggregate.h2_at_open_limit);
    status_json_field(out, "h2_at_running_limit", aggregate.h2_at_running_limit);
    status_json_field(out, "h2_at_streaming_limit", aggregate.h2_at_streaming_limit);
    status_json_field(out, "drain_announcement", aggregate.drain_announcement);
    status_json_field(out, "drain_final", aggregate.drain_final);
    status_json_field(out, "drain_half_closed", aggregate.drain_half_closed);
    status_json_field(out, "drain_outstanding", aggregate.drain_outstanding);
    status_json_field(out, "drain_oldest_ms", aggregate.drain_oldest_ms);
    format(out, ",\"owners\":[");
    var first = true;
    for id in source.expected {
        if !status_present(source, id) {
            continue;
        }
        let frame .= source.frames[id];
        if !first {
            out.push(44);
        }
        first = false;
        format(out, "{\"owner\":", id);
        status_json_field(out, "h2_pool_used", frame.h2_pool_used);
        status_json_field(out, "h2_pool_capacity", frame.h2_pool_capacity);
        status_json_field(out, "h2_pool_peak_sampled", frame.h2_pool_peak_sampled);
        status_json_field(out, "connection_limit", frame.connection_limit);
        status_json_field(out, "connections", frame.connections);
        status_json_field(out, "handshake_limit", frame.handshake_limit);
        status_json_field(out, "handshaking", frame.handshaking);
        status_json_field(out, "h2_running", frame.h2_running);
        status_json_field(out, "h2_streaming", frame.h2_streaming);
        status_json_field(out, "h2_pending", frame.h2_pending);
        out.push(125);
    }
    format(out, "]}");
}

fn status_json_requests(out: u8[>..]&, aggregate: StatusFrame&) {
    format(out, ",\"requests\":{\"total_rows\":", aggregate.total_rows,
        ",\"omitted_rows\":", aggregate.total_rows - aggregate.rows.len, ",\"rows\":[");
    var first = true;
    for row in aggregate.rows {
        if !first {
            out.push(44);
        }
        first = false;
        format(out, "{\"owner\":", row.owner, ",\"listener\":", row.listener,
            ",\"connection\":", row.connection, ",\"generation\":", row.generation,
            ",\"request\":", row.request, ",\"route\":", row.route,
            ",\"protocol\":\"", if row.protocol == 1 {
                "HTTP/1"
            } else {
                "HTTP/2"
            }, "\",\"phase\":\"", status_row_phase(row), "\",\"age_ms\":", row.age, "}");
    }
    format(out, "]}");
}

fn status_json_events(out: u8[>..]&, aggregate: StatusFrame&) {
    format(out, ",\"events\":{\"delivered\":", aggregate.counters.delivered);
    status_json_field(out, "cancelled", aggregate.counters.cancelled);
    status_json_field(out, "generated_errors", aggregate.counters.generated_errors);
    status_json_field(out, "generated_client_errors", aggregate.counters.generated_client_errors);
    status_json_field(out, "generated_server_errors", aggregate.counters.generated_server_errors);
    status_json_field(out, "generated_h2_resets", aggregate.counters.generated_h2_resets);
    status_json_field(out, "refused", aggregate.counters.refused);
    status_json_field(out, "peer_cancelled", aggregate.counters.peer_cancelled);
    out.push(125);
}

fn status_json_durations(out: u8[>..]&, aggregate: StatusFrame&, source: StatusSource&) {
    format(out, ",\"durations\":{\"enabled\":", if source.duration_stats {
            "true"
        } else {
            "false"
        }, ",\"units\":\"seconds\"");
    let names: const u8[:][STATUS_PHASE_COUNT] = ["total", "request_head", "request_body", "request_receive",
        "processing", "response", "connection_setup"];
    for index in STATUS_PHASE_COUNT {
        format(out, ",\"", names[index], "\":");
        status_json_histogram(out, aggregate.durations[index]);
    }
    out.push(125);
}

fn status_json_memory(out: u8[>..]&, aggregate: StatusFrame&) {
    format(out, ",\"memory\":{\"server_owned_bytes\":", aggregate.server_owned_bytes);
    status_json_field(out, "used_payload_bytes", aggregate.used_payload_bytes);
    status_json_field(out, "payload_capacity_bytes", aggregate.payload_capacity_bytes);
    out.push(125);
}

fn status_json_ssl(out: u8[>..]&, aggregate: StatusFrame&) {
    format(out, ",\"ssl\":{\"handshaking\":", aggregate.handshaking);
    status_json_field(out, "established", aggregate.established);
    status_json_field(out, "h1_selected", aggregate.counters.h1_selected);
    status_json_field(out, "h2_selected", aggregate.counters.h2_selected);
    status_json_field(out, "failed", aggregate.counters.failed);
    out.push(125);
}

fn status_row_phase(row: StatusRow) -> const u8[:] {
    if row.protocol == 1 {
        if row.phase == 0 {
            return "head";
        }
        if row.phase == 1 {
            return "body";
        }
        if row.phase == 2 {
            return "continue";
        }
        if row.phase == 3 {
            return "response";
        }
        if row.phase == 4 {
            return "executing";
        }
        return "other";
    }
    if row.phase == 1 {
        return "running";
    }
    if row.phase == 2 {
        return "streaming";
    }
    if row.phase == 3 {
        return "pending";
    }
    return "open";
}
