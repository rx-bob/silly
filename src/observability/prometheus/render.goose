namespace silly;

import std;

import src.observability.prometheus.cardinality;
import src.observability.prometheus.escape;
import src.observability.prometheus.h3_bridge;
import src.observability.prometheus.options;
import src.observability.prometheus.render_histograms;
import src.observability.status.json;
import src.observability.status.options;
import src.observability.status.types;

fn prom_header(out: u8[>..]&, cap: i64, name: const u8[:], help: const u8[:], kind: const u8[:]) -> bool {
    return prom_append_text(out, cap, "# HELP ")
        && prom_append_text(out, cap, name)
        && prom_append_byte(out, cap, ' ')
        && prom_append_text(out, cap, help)
        && prom_append_byte(out, cap, '\n')
        && prom_append_text(out, cap, "# TYPE ")
        && prom_append_text(out, cap, name)
        && prom_append_byte(out, cap, ' ')
        && prom_append_text(out, cap, kind)
        && prom_append_byte(out, cap, '\n');
}

fn prom_sample_i64(out: u8[>..]&, cap: i64, name: const u8[:], value: i64) -> bool {
    var num: u8[>..] = [];
    format(num, value);
    return prom_append_text(out, cap, name)
        && prom_append_byte(out, cap, ' ')
        && prom_append_text(out, cap, num)
        && prom_append_byte(out, cap, '\n');
}

fn prom_sample_ms(out: u8[>..]&, cap: i64, name: const u8[:], value_ms: i64) -> bool {
    return prom_append_text(out, cap, name)
        && prom_append_byte(out, cap, ' ')
        && prom_append_ms_as_seconds(out, cap, value_ms)
        && prom_append_byte(out, cap, '\n');
}

fn prom_sample_label1(out: u8[>..]&, cap: i64, name: const u8[:],
    k1: const u8[:], v1: const u8[:], value: i64) -> bool {
        var num: u8[>..] = [];
        format(num, value);
        return prom_append_text(out, cap, name)
            && prom_append_byte(out, cap, '{')
            && prom_append_text(out, cap, k1)
            && prom_append_text(out, cap, "=\"")
            && prom_escape_label(out, cap, v1)
            && prom_append_text(out, cap, "\"} ")
            && prom_append_text(out, cap, num)
            && prom_append_byte(out, cap, '\n');
    }

fn prom_render_coverage(out: u8[>..]&, cap: i64, source: StatusSource&, aggregate: StatusFrame&,
    modules: i64, breakdown: PrometheusBreakdown&) -> bool {
        var present = 0;
        var age = 0;
        var peak_h2 = 0;
        for id in source.expected {
            if status_present(source, id) {
                present += 1;
                let frame .= source.frames[id];
                age = max(age, status_age(source.now, frame.sampled));
                peak_h2 = max(peak_h2, frame.h2_pool_peak_sampled);
                status_sum(aggregate, frame, modules);
            }
        }
        aggregate.h2_pool_peak_sampled = peak_h2;
        if present == 0 {
            age = 0;
        }
        let complete = if present == source.expected {
            1
        } else {
            0
        };
        if !prom_header(out, cap, "silly_status_complete",
            "Whether all expected status owners reported fresh snapshots.", "gauge")
            || !prom_sample_i64(out, cap, "silly_status_complete", complete)
            || !prom_header(out, cap, "silly_status_owners_expected",
            "Expected number of status owners.", "gauge")
            || !prom_sample_i64(out, cap, "silly_status_owners_expected", source.expected)
            || !prom_header(out, cap, "silly_status_owners_present",
            "Number of status owners with fresh snapshots.", "gauge")
            || !prom_sample_i64(out, cap, "silly_status_owners_present", present)
            || !prom_header(out, cap, "silly_status_snapshot_age_seconds",
            "Maximum age of fresh status snapshots in seconds.", "gauge")
            || !prom_sample_ms(out, cap, "silly_status_snapshot_age_seconds", age)
            || !prom_header(out, cap, "silly_metrics_cardinality_overflow_total",
            "Label cardinality overflow events folded into __other__.", "counter")
            || !prom_sample_label1(out, cap, "silly_metrics_cardinality_overflow_total",
            "dimension", "host", breakdown.host_overflow)
            || !prom_sample_label1(out, cap, "silly_metrics_cardinality_overflow_total",
            "dimension", "route", breakdown.route_overflow)
            || !prom_sample_label1(out, cap, "silly_metrics_cardinality_overflow_total",
            "dimension", "series", breakdown.series_overflow) {
                return false;
            }
        return true;
    }

fn prom_render_main(out: u8[>..]&, cap: i64, aggregate: StatusFrame&, source: StatusSource&,
    h3: const H3StatusFrame&) -> bool {
        let uptime_ms = max(0, status_age(source.now, source.started));
        return prom_header(out, cap, "silly_uptime_seconds", "Server uptime in seconds.", "gauge")
            && prom_sample_ms(out, cap, "silly_uptime_seconds", uptime_ms)
            && prom_header(out, cap, "silly_workers", "Configured status owner workers.", "gauge")
            && prom_sample_i64(out, cap, "silly_workers", source.expected)
            && prom_header(out, cap, "silly_listeners", "Configured listeners.", "gauge")
            && prom_sample_i64(out, cap, "silly_listeners", source.listener_count)
            && prom_header(out, cap, "silly_connections", "Active connections by protocol.", "gauge")
            && prom_sample_label1(out, cap, "silly_connections", "protocol", "http1", aggregate.h1)
            && prom_sample_label1(out, cap, "silly_connections", "protocol", "http2", aggregate.h2)
            && prom_sample_label1(out, cap, "silly_connections", "protocol", "http3", h3.connections)
            && prom_sample_label1(out, cap, "silly_connections", "protocol", "detecting", aggregate.detecting)
            && prom_header(out, cap, "silly_connections_state",
            "Active connections by lifecycle state.", "gauge")
            && prom_sample_label1(out, cap, "silly_connections_state", "state", "handshaking",
            status_add(aggregate.handshaking, h3.handshaking))
            && prom_sample_label1(out, cap, "silly_connections_state", "state", "established",
            status_add(aggregate.established, h3.established))
            && prom_sample_label1(out, cap, "silly_connections_state", "state", "closing",
            status_add(aggregate.closing, h3.closing))
            && prom_header(out, cap, "silly_connection_limit", "Configured connection limit.", "gauge")
            && prom_sample_i64(out, cap, "silly_connection_limit", aggregate.connection_limit)
            && prom_header(out, cap, "silly_handshake_limit",
            "Configured concurrent handshake limit.", "gauge")
            && prom_sample_i64(out, cap, "silly_handshake_limit", aggregate.handshake_limit)
            && prom_header(out, cap, "silly_http2_streams", "Active HTTP/2 streams by state.", "gauge")
            && prom_sample_label1(out, cap, "silly_http2_streams", "state", "open", aggregate.h2_open)
            && prom_sample_label1(out, cap, "silly_http2_streams", "state", "running", aggregate.h2_running)
            && prom_sample_label1(out, cap, "silly_http2_streams", "state", "streaming", aggregate.h2_streaming)
            && prom_sample_label1(out, cap, "silly_http2_streams", "state", "pending", aggregate.h2_pending)
            && prom_header(out, cap, "silly_http2_pool_capacity", "HTTP/2 stream pool capacity.", "gauge")
            && prom_sample_i64(out, cap, "silly_http2_pool_capacity", aggregate.h2_pool_capacity)
            && prom_header(out, cap, "silly_http2_pool_used", "HTTP/2 stream pool slots in use.", "gauge")
            && prom_sample_i64(out, cap, "silly_http2_pool_used", aggregate.h2_pool_used)
            && prom_header(out, cap, "silly_http2_pool_peak_sampled",
            "Sampled peak HTTP/2 stream pool usage.", "gauge")
            && prom_sample_i64(out, cap, "silly_http2_pool_peak_sampled", aggregate.h2_pool_peak_sampled)
            && prom_header(out, cap, "silly_http2_connections_at_limit",
            "HTTP/2 connections currently at stream limits.", "gauge")
            && prom_sample_label1(out, cap, "silly_http2_connections_at_limit", "limit", "open",
            aggregate.h2_at_open_limit)
            && prom_sample_label1(out, cap, "silly_http2_connections_at_limit", "limit", "running",
            aggregate.h2_at_running_limit)
            && prom_sample_label1(out, cap, "silly_http2_connections_at_limit", "limit", "streaming",
            aggregate.h2_at_streaming_limit)
            && prom_header(out, cap, "silly_http3_connections", "Active HTTP/3 connections.", "gauge")
            && prom_sample_i64(out, cap, "silly_http3_connections", h3.connections)
            && prom_header(out, cap, "silly_http3_streams", "Active HTTP/3 streams by state.", "gauge")
            && prom_sample_label1(out, cap, "silly_http3_streams", "state", "open", h3.open_streams)
            && prom_sample_label1(out, cap, "silly_http3_streams", "state", "running", h3.running_streams)
            && prom_sample_label1(out, cap, "silly_http3_streams", "state", "streaming", h3.streaming_streams)
            && prom_sample_label1(out, cap, "silly_http3_streams", "state", "pending", h3.pending_streams)
            && prom_header(out, cap, "silly_drain_connections", "Draining connections by phase.", "gauge")
            && prom_sample_label1(out, cap, "silly_drain_connections", "phase", "announcement",
            status_add(aggregate.drain_announcement, h3.draining))
            && prom_sample_label1(out, cap, "silly_drain_connections", "phase", "final",
            aggregate.drain_final)
            && prom_sample_label1(out, cap, "silly_drain_connections", "phase", "half_closed",
            aggregate.drain_half_closed)
            && prom_header(out, cap, "silly_drain_outstanding_streams",
            "Outstanding streams on draining connections.", "gauge")
            && prom_sample_i64(out, cap, "silly_drain_outstanding_streams", aggregate.drain_outstanding)
            && prom_header(out, cap, "silly_drain_oldest_seconds",
            "Age of oldest draining connection in seconds.", "gauge")
            && prom_sample_ms(out, cap, "silly_drain_oldest_seconds", aggregate.drain_oldest_ms);
    }

fn prom_render_requests(out: u8[>..]&, cap: i64, aggregate: StatusFrame&, h3: const H3StatusFrame&) -> bool {
    var h1_inflight = 0;
    var h2_inflight = 0;
    for row in aggregate.rows {
        if row.protocol == 2 {
            h2_inflight += 1;
        } else {
            h1_inflight += 1;
        }
    }
    return prom_header(out, cap, "silly_inflight_requests", "In-flight requests.", "gauge")
        && prom_sample_i64(out, cap, "silly_inflight_requests",
        status_add(aggregate.total_rows, h3.open_streams))
        && prom_header(out, cap, "silly_inflight_requests_by_protocol",
        "In-flight requests by protocol.", "gauge")
        && prom_sample_label1(out, cap, "silly_inflight_requests_by_protocol", "protocol", "http1", h1_inflight)
        && prom_sample_label1(out, cap, "silly_inflight_requests_by_protocol", "protocol", "http2", h2_inflight)
        && prom_sample_label1(out, cap, "silly_inflight_requests_by_protocol",
        "protocol", "http3", h3.open_streams);
}

struct PromSeriesLabels {
    fe: i64 = 0,
    be: i64 = 0,
    host: const u8[:] = "",
    route: const u8[:] = "",
    sc: i64 = 0,
    count: i64 = 0,
}

fn prom_render_series_line(out: u8[>..]&, cap: i64, line: PromSeriesLabels) -> bool {
    var num: u8[>..] = [];
    format(num, line.count);
    return prom_append_text(out, cap, "silly_http_requests_total{frontend_protocol=\"")
        && prom_append_text(out, cap, prom_frontend_name(line.fe))
        && prom_append_text(out, cap, "\",backend_protocol=\"")
        && prom_append_text(out, cap, prom_backend_name(line.be))
        && prom_append_text(out, cap, "\",host=\"")
        && prom_escape_label(out, cap, line.host)
        && prom_append_text(out, cap, "\",route=\"")
        && prom_escape_label(out, cap, line.route)
        && prom_append_text(out, cap, "\",status_class=\"")
        && prom_append_text(out, cap, prom_status_class_name(line.sc))
        && prom_append_text(out, cap, "\"} ")
        && prom_append_text(out, cap, num)
        && prom_append_byte(out, cap, '\n');
}

fn prom_render_event_totals(out: u8[>..]&, cap: i64, aggregate: StatusFrame&,
    breakdown: PrometheusBreakdown&) -> bool {
        return prom_header(out, cap, "silly_requests_total", "Completed requests by outcome.", "counter")
            && prom_sample_label1(out, cap, "silly_requests_total", "outcome", "delivered",
            aggregate.counters.delivered)
            && prom_sample_label1(out, cap, "silly_requests_total", "outcome", "cancelled",
            aggregate.counters.cancelled)
            && prom_header(out, cap, "silly_generated_errors_total",
            "Server-generated errors by class.", "counter")
            && prom_sample_label1(out, cap, "silly_generated_errors_total", "class", "4xx",
            aggregate.counters.generated_client_errors)
            && prom_sample_label1(out, cap, "silly_generated_errors_total", "class", "5xx",
            aggregate.counters.generated_server_errors)
            && prom_sample_label1(out, cap, "silly_generated_errors_total", "class", "h2_reset",
            aggregate.counters.generated_h2_resets)
            && prom_header(out, cap, "silly_streams_refused_total", "Refused streams.", "counter")
            && prom_sample_i64(out, cap, "silly_streams_refused_total", aggregate.counters.refused)
            && prom_header(out, cap, "silly_streams_peer_cancelled_total",
            "Streams cancelled by peer.", "counter")
            && prom_sample_i64(out, cap, "silly_streams_peer_cancelled_total",
            aggregate.counters.peer_cancelled)
            && prom_header(out, cap, "silly_frontend_requests_total",
            "Completed requests by frontend protocol.", "counter")
            && prom_sample_label1(out, cap, "silly_frontend_requests_total", "protocol", "http1",
            breakdown.frontend_totals[1])
            && prom_sample_label1(out, cap, "silly_frontend_requests_total", "protocol", "http2",
            breakdown.frontend_totals[2])
            && prom_sample_label1(out, cap, "silly_frontend_requests_total", "protocol", "http3",
            breakdown.frontend_totals[3])
            && prom_header(out, cap, "silly_backend_requests_total",
            "Completed proxied requests by backend protocol.", "counter")
            && prom_sample_label1(out, cap, "silly_backend_requests_total", "protocol", "http1",
            breakdown.backend_totals[1])
            && prom_sample_label1(out, cap, "silly_backend_requests_total", "protocol", "http2",
            breakdown.backend_totals[2])
            && prom_sample_label1(out, cap, "silly_backend_requests_total", "protocol", "http3",
            breakdown.backend_totals[3])
            && prom_header(out, cap, "silly_http_requests_total",
            "Completed requests by protocol, host, route, and status class.", "counter");
    }

fn prom_render_events(out: u8[>..]&, cap: i64, aggregate: StatusFrame&, breakdown: PrometheusBreakdown&) -> bool {
    if !prom_render_event_totals(out, cap, aggregate, breakdown) {
        return false;
    }
    for i in breakdown.series_count {
        let entry = breakdown.series[i];
        if entry.count <= 0 {
            continue;
        }
        let host: const u8[:] = if entry.host_idx >= 0 && entry.host_idx < breakdown.host_count {
            breakdown.hosts[entry.host_idx].bytes[..breakdown.hosts[entry.host_idx].len]
        } else {
            "__other__"
        };
        let route: const u8[:] = if entry.route_idx >= 0 && entry.route_idx < breakdown.route_count {
            breakdown.routes[entry.route_idx].bytes[..breakdown.routes[entry.route_idx].len]
        } else if entry.route_idx == PROM_ROUTE_UNMATCHED {
            "__unmatched__"
        } else {
            "__other__"
        };
        if !prom_render_series_line(out, cap, PromSeriesLabels {
            fe: entry.frontend,
            be: entry.backend,
            host: host,
            route: route,
            sc: entry.status_class,
            count: entry.count,
        }) {
            return false;
        }
    }
    for fe in PROM_PROTO_COUNT {
        for be in PROM_PROTO_COUNT {
            for sc in PROM_STATUS_CLASS_COUNT {
                let count = breakdown.overflow_matrix[prom_overflow_slot(fe, be, sc)];
                if count > 0 {
                    if !prom_render_series_line(out, cap, PromSeriesLabels {
                        fe: fe,
                        be: be,
                        host: "__other__",
                        route: "__other__",
                        sc: sc,
                        count: count,
                    }) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

fn prom_render_durations(out: u8[>..]&, cap: i64, aggregate: StatusFrame&, source: StatusSource&) -> bool {
    let enabled = if source.duration_stats {
        1
    } else {
        0
    };
    if !prom_header(out, cap, "silly_duration_stats_enabled",
        "Whether request duration histograms are enabled.", "gauge")
        || !prom_sample_i64(out, cap, "silly_duration_stats_enabled", enabled) {
            return false;
    }
    if !source.duration_stats {
        return true;
    }
    return prom_render_duration_histograms(out, cap, aggregate.durations);
}

fn prom_render_memory(out: u8[>..]&, cap: i64, aggregate: StatusFrame&) -> bool {
    return prom_header(out, cap, "silly_memory_server_owned_bytes", "Server-owned buffer bytes.", "gauge")
        && prom_sample_i64(out, cap, "silly_memory_server_owned_bytes", aggregate.server_owned_bytes)
        && prom_header(out, cap, "silly_memory_payload_capacity_bytes",
        "Total payload buffer capacity in bytes.", "gauge")
        && prom_sample_i64(out, cap, "silly_memory_payload_capacity_bytes", aggregate.payload_capacity_bytes)
        && prom_header(out, cap, "silly_memory_used_payload_bytes",
        "Currently used payload buffer bytes.", "gauge")
        && prom_sample_i64(out, cap, "silly_memory_used_payload_bytes", aggregate.used_payload_bytes);
}

fn prom_render_ssl(out: u8[>..]&, cap: i64, aggregate: StatusFrame&, h3: const H3StatusFrame&,
    upstream: const UpstreamStatsSnapshot&) -> bool {
        if !prom_header(out, cap, "silly_tls_handshakes_in_progress",
            "TLS handshakes currently in progress.", "gauge")
            || !prom_sample_i64(out, cap, "silly_tls_handshakes_in_progress",
            status_add(aggregate.handshaking, h3.handshaking))
            || !prom_header(out, cap, "silly_tls_sessions_established", "Established TLS sessions.", "gauge")
            || !prom_sample_i64(out, cap, "silly_tls_sessions_established",
            status_add(aggregate.established, h3.established))
            || !prom_header(out, cap, "silly_tls_alpn_selected_total", "ALPN protocol selections.", "counter")
            || !prom_sample_label1(out, cap, "silly_tls_alpn_selected_total", "protocol", "http1",
            aggregate.counters.h1_selected)
            || !prom_sample_label1(out, cap, "silly_tls_alpn_selected_total", "protocol", "http2",
            aggregate.counters.h2_selected)
            || !prom_sample_label1(out, cap, "silly_tls_alpn_selected_total", "protocol", "http3",
            h3.h3_selected)
            || !prom_header(out, cap, "silly_tls_handshakes_failed_total", "Failed TLS handshakes.", "counter")
            || !prom_sample_i64(out, cap, "silly_tls_handshakes_failed_total",
            status_add(aggregate.counters.failed, h3.failed_handshakes))
            || !prom_header(out, cap, "silly_http3_resumptions_total", "HTTP/3 resumed sessions.", "counter")
            || !prom_sample_i64(out, cap, "silly_http3_resumptions_total", h3.resumed_sessions)
            || !prom_header(out, cap, "silly_http3_key_updates_total", "HTTP/3 QUIC key updates.", "counter")
            || !prom_sample_i64(out, cap, "silly_http3_key_updates_total", h3.key_updates)
            || !prom_header(out, cap, "silly_http3_migrations_total",
            "HTTP/3 connection migrations by outcome.", "counter")
            || !prom_sample_label1(out, cap, "silly_http3_migrations_total", "outcome", "succeeded",
            h3.migrations_succeeded)
            || !prom_sample_label1(out, cap, "silly_http3_migrations_total", "outcome", "failed",
            h3.migrations_failed)
            || !prom_header(out, cap, "silly_http3_retries_total", "HTTP/3 Retry packets by outcome.", "counter")
            || !prom_sample_label1(out, cap, "silly_http3_retries_total", "outcome", "issued", h3.retry_issued)
            || !prom_sample_label1(out, cap, "silly_http3_retries_total", "outcome", "rejected", h3.retry_rejected) {
                return false;
        }
        if upstream.active {
            if !prom_header(out, cap, "silly_upstream_sessions_live",
                "Live upstream HTTP/2 and HTTP/3 sessions.", "gauge")
                || !prom_sample_label1(out, cap, "silly_upstream_sessions_live", "protocol", "http2",
                upstream.h2_sessions_live)
                || !prom_sample_label1(out, cap, "silly_upstream_sessions_live", "protocol", "http3",
                upstream.h3_sessions_live)
                || !prom_header(out, cap, "silly_upstream_requests_total",
                "Upstream requests by protocol.", "counter")
                || !prom_sample_label1(out, cap, "silly_upstream_requests_total", "protocol", "http2",
                upstream.h2_requests_total)
                || !prom_sample_label1(out, cap, "silly_upstream_requests_total", "protocol", "http3",
                upstream.h3_requests_total)
                || !prom_header(out, cap, "silly_upstream_tls_session_cache_total",
                "Upstream TLS session cache outcomes.", "counter")
                || !prom_sample_label1(out, cap, "silly_upstream_tls_session_cache_total", "outcome", "hit",
                upstream.tls_cache_hits)
                || !prom_sample_label1(out, cap, "silly_upstream_tls_session_cache_total", "outcome", "miss",
                upstream.tls_cache_misses) {
                    return false;
                }
        }
        return true;
    }

fn status_prometheus(source: StatusSource&, modules: i64, out: u8[>..]&, cap: i64) -> bool {
    let limit = min(cap, PROMETHEUS_BYTES_MAX);
    if limit <= 0 {
        return false;
    }
    source.work.encodes = status_add(source.work.encodes, 1);
    var aggregate = StatusFrame {
    };
    var h3 = H3StatusFrame {
    };
    h3_status_aggregate(source.epoch, source.now, h3);
    let upstream = upstream_stats_get();
    var breakdown = PrometheusBreakdown {
    };
    if source.prom_breakdown.len > 0 {
        breakdown = source.prom_breakdown[0];
    }
    prom_merge_breakdown(breakdown, h3.breakdown);
    if !prom_render_coverage(out, limit, source, aggregate, modules, breakdown) {
        return false;
    }
    aggregate.counters.delivered = status_add(aggregate.counters.delivered, h3.delivered);
    aggregate.counters.cancelled = status_add(aggregate.counters.cancelled, h3.cancelled);
    aggregate.counters.generated_client_errors =
        status_add(aggregate.counters.generated_client_errors, h3.generated_4xx);
    aggregate.counters.generated_server_errors =
        status_add(aggregate.counters.generated_server_errors, h3.generated_5xx);
    if (modules & STATUS_MAIN) != 0 && !prom_render_main(out, limit, aggregate, source, h3) {
        return false;
    }
    if (modules & STATUS_REQUESTS) != 0 && !prom_render_requests(out, limit, aggregate, h3) {
        return false;
    }
    if (modules & STATUS_EVENTS) != 0 && !prom_render_events(out, limit, aggregate, breakdown) {
        return false;
    }
    if (modules & STATUS_DURATIONS) != 0 && !prom_render_durations(out, limit, aggregate, source) {
        return false;
    }
    if (modules & STATUS_MEMORY) != 0 && !prom_render_memory(out, limit, aggregate) {
        return false;
    }
    if (modules & STATUS_SSL) != 0 && !prom_render_ssl(out, limit, aggregate, h3, upstream) {
        return false;
    }
    return out.len <= limit;
}

fn status_prometheus_active(source: StatusSource?) -> bool {
    guard source else {
        return false;
    }
    return (source.modules & STATUS_PROMETHEUS) != 0 && source.prom_breakdown.len > 0;
}

fn prom_backend_from_text(text: const u8[:]) -> PromBackendProto {
    if text == "HTTP/1.0" || text == "HTTP/1.1" {
        return PromBackendProto.Http1;
    }
    if text == "HTTP/2.0" || text == "HTTP/2" {
        return PromBackendProto.Http2;
    }
    if text == "HTTP/3.0" || text == "HTTP/3" {
        return PromBackendProto.Http3;
    }
    return PromBackendProto.None;
}

fn status_record_prometheus_request(source: StatusSource?, sample: PromRequestSample) {
    guard source else {
        return;
    }
    if (source.modules & STATUS_PROMETHEUS) == 0 || source.prom_breakdown.len == 0 {
        return;
    }
    prom_record_request(source.prom_breakdown[0], sample);
}
