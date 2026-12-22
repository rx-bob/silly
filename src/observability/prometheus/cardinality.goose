namespace silly;

import std;

import src.observability.prometheus.escape;
import src.observability.prometheus.options;

const PROM_HOST_OTHER: i64 = -1;
const PROM_ROUTE_OTHER: i64 = -1;
const PROM_ROUTE_UNMATCHED: i64 = -2;
const PROM_PROTO_COUNT = 4;
const PROM_STATUS_CLASS_COUNT = 6;
const PROM_OVERFLOW_MATRIX_LEN = 96;

enum PromFrontendProto {
    Unknown,
    Http1,
    Http2,
    Http3,
}

enum PromBackendProto {
    None,
    Http1,
    Http2,
    Http3,
}

enum PromStatusClass {
    Other,
    S1xx,
    S2xx,
    S3xx,
    S4xx,
    S5xx,
}

struct PromLabelSlot {
    bytes: u8[PROM_LABEL_BYTES_MAX] = [0; PROM_LABEL_BYTES_MAX],
    len: i64 = 0,
}

struct PromSeriesEntry {
    host_idx: i64 = PROM_HOST_OTHER,
    route_idx: i64 = PROM_ROUTE_UNMATCHED,
    frontend: i64 = 0,
    backend: i64 = 0,
    status_class: i64 = 0,
    count: i64 = 0,
}

struct PromRequestSample {
    host: const u8[:] = "",
    route_template: const u8[:] = "",
    matched: bool = false,
    frontend: PromFrontendProto = PromFrontendProto.Unknown,
    backend: PromBackendProto = PromBackendProto.None,
    status_code: i64 = 0,
}

struct PrometheusBreakdown {
    max_hosts: i64 = PROMETHEUS_DEFAULT_MAX_HOSTS,
    max_routes: i64 = PROMETHEUS_DEFAULT_MAX_ROUTES,
    host_count: i64 = 0,
    route_count: i64 = 0,
    series_count: i64 = 0,
    host_overflow: i64 = 0,
    route_overflow: i64 = 0,
    series_overflow: i64 = 0,
    hosts: PromLabelSlot[PROMETHEUS_HARD_MAX_HOSTS] = [PromLabelSlot {
    }; PROMETHEUS_HARD_MAX_HOSTS],
    routes: PromLabelSlot[PROMETHEUS_HARD_MAX_ROUTES] = [PromLabelSlot {
    }; PROMETHEUS_HARD_MAX_ROUTES],
    frontend_totals: i64[PROM_PROTO_COUNT] = [0; PROM_PROTO_COUNT],
    backend_totals: i64[PROM_PROTO_COUNT] = [0; PROM_PROTO_COUNT],
    series: PromSeriesEntry[PROMETHEUS_SERIES_MAX] = [PromSeriesEntry {
    }; PROMETHEUS_SERIES_MAX],
    overflow_matrix: i64[PROM_OVERFLOW_MATRIX_LEN] = [0; PROM_OVERFLOW_MATRIX_LEN],
}

let EMPTY_PROM_BREAKDOWN: PrometheusBreakdown[0] = [];

fn prom_frontend_index(proto: PromFrontendProto) -> i64 {
    return match proto {
        Unknown => 0,
        Http1 => 1,
        Http2 => 2,
        Http3 => 3,
    };
}

fn prom_backend_index(proto: PromBackendProto) -> i64 {
    return match proto {
        None => 0,
        Http1 => 1,
        Http2 => 2,
        Http3 => 3,
    };
}

fn prom_status_class(code: i64) -> PromStatusClass {
    if code >= 100 && code < 200 {
        return PromStatusClass.S1xx;
    }
    if code >= 200 && code < 300 {
        return PromStatusClass.S2xx;
    }
    if code >= 300 && code < 400 {
        return PromStatusClass.S3xx;
    }
    if code >= 400 && code < 500 {
        return PromStatusClass.S4xx;
    }
    if code >= 500 && code < 600 {
        return PromStatusClass.S5xx;
    }
    return PromStatusClass.Other;
}

fn prom_status_class_index(sc: PromStatusClass) -> i64 {
    return match sc {
        Other => 0,
        S1xx => 1,
        S2xx => 2,
        S3xx => 3,
        S4xx => 4,
        S5xx => 5,
    };
}

fn prom_frontend_name(index: i64) -> const u8[:] {
    if index == 1 {
        return "http1";
    }
    if index == 2 {
        return "http2";
    }
    if index == 3 {
        return "http3";
    }
    return "unknown";
}

fn prom_backend_name(index: i64) -> const u8[:] {
    if index == 1 {
        return "http1";
    }
    if index == 2 {
        return "http2";
    }
    if index == 3 {
        return "http3";
    }
    return "none";
}

fn prom_status_class_name(index: i64) -> const u8[:] {
    if index == 1 {
        return "1xx";
    }
    if index == 2 {
        return "2xx";
    }
    if index == 3 {
        return "3xx";
    }
    if index == 4 {
        return "4xx";
    }
    if index == 5 {
        return "5xx";
    }
    return "other";
}

fn prom_overflow_slot(fe: i64, be: i64, sc: i64) -> i64 {
    return (fe * PROM_PROTO_COUNT + be) * PROM_STATUS_CLASS_COUNT + sc;
}

fn prom_slot_equals(slot: PromLabelSlot&, buf: u8[PROM_LABEL_BYTES_MAX]&, len: i64) -> bool {
    if slot.len != len {
        return false;
    }
    for index in len {
        if slot.bytes[index] != buf[index] {
            return false;
        }
    }
    return true;
}

fn prom_intern_host_buf(table: PrometheusBreakdown&, buf: u8[PROM_LABEL_BYTES_MAX]&, len: i64) -> i64 {
    if len <= 0 {
        return PROM_HOST_OTHER;
    }
    let cap = min(max(1, table.max_hosts), PROMETHEUS_HARD_MAX_HOSTS);
    for index in table.host_count {
        if prom_slot_equals(table.hosts[index], buf, len) {
            return index;
        }
    }
    if table.host_count < cap {
        let idx = table.host_count;
        table.host_count += 1;
        table.hosts[idx].len = len;
        for i in len {
            table.hosts[idx].bytes[i] = buf[i];
        }
        return idx;
    }
    table.host_overflow += 1;
    return PROM_HOST_OTHER;
}

fn prom_intern_route_buf(table: PrometheusBreakdown&, buf: u8[PROM_LABEL_BYTES_MAX]&, len: i64) -> i64 {
    if len <= 0 {
        return PROM_ROUTE_UNMATCHED;
    }
    let cap = min(max(1, table.max_routes), PROMETHEUS_HARD_MAX_ROUTES);
    for index in table.route_count {
        if prom_slot_equals(table.routes[index], buf, len) {
            return index;
        }
    }
    if table.route_count < cap {
        let idx = table.route_count;
        table.route_count += 1;
        table.routes[idx].len = len;
        for i in len {
            table.routes[idx].bytes[i] = buf[i];
        }
        return idx;
    }
    table.route_overflow += 1;
    return PROM_ROUTE_OTHER;
}

fn prom_add_series(table: PrometheusBreakdown&, entry: PromSeriesEntry) {
    if entry.count <= 0 {
        return;
    }
    for index in table.series_count {
        let existing .= table.series[index];
        if existing.host_idx == entry.host_idx
            && existing.route_idx == entry.route_idx
            && existing.frontend == entry.frontend
            && existing.backend == entry.backend
            && existing.status_class == entry.status_class {
                existing.count += entry.count;
                return;
        }
    }
    if table.series_count < PROMETHEUS_SERIES_MAX {
        let idx = table.series_count;
        table.series_count += 1;
        table.series[idx] = entry;
        return;
    }
    table.series_overflow += 1;
    let slot = prom_overflow_slot(entry.frontend, entry.backend, entry.status_class);
    table.overflow_matrix[slot] += entry.count;
}

fn prom_record_request(table: PrometheusBreakdown&, sample: PromRequestSample) {
    let fe = prom_frontend_index(sample.frontend);
    let be = prom_backend_index(sample.backend);
    let sc = prom_status_class_index(prom_status_class(sample.status_code));
    table.frontend_totals[fe] += 1;
    if be != 0 {
        table.backend_totals[be] += 1;
    }
    var host_buf: u8[PROM_LABEL_BYTES_MAX] = [0; PROM_LABEL_BYTES_MAX];
    let host_len = prom_normalize_host(sample.host, host_buf);
    let host_idx = prom_intern_host_buf(table, host_buf, host_len);
    var route_idx = PROM_ROUTE_UNMATCHED;
    if sample.matched {
        var route_buf: u8[PROM_LABEL_BYTES_MAX] = [0; PROM_LABEL_BYTES_MAX];
        let route_len = prom_normalize_route(sample.route_template, route_buf);
        route_idx = prom_intern_route_buf(table, route_buf, route_len);
    }
    prom_add_series(table, PromSeriesEntry {
        host_idx: host_idx,
        route_idx: route_idx,
        frontend: fe,
        backend: be,
        status_class: sc,
        count: 1,
    });
}

fn prom_merge_breakdown(target: PrometheusBreakdown&, frame: PrometheusBreakdown&) {
    for i in PROM_PROTO_COUNT {
        target.frontend_totals[i] += frame.frontend_totals[i];
        target.backend_totals[i] += frame.backend_totals[i];
    }
    target.host_overflow += frame.host_overflow;
    target.route_overflow += frame.route_overflow;
    target.series_overflow += frame.series_overflow;
    for i in PROM_OVERFLOW_MATRIX_LEN {
        target.overflow_matrix[i] += frame.overflow_matrix[i];
    }
    var host_map: i64[PROMETHEUS_HARD_MAX_HOSTS] = [PROM_HOST_OTHER; PROMETHEUS_HARD_MAX_HOSTS];
    for i in frame.host_count {
        host_map[i] = prom_intern_host_buf(target, frame.hosts[i].bytes, frame.hosts[i].len);
    }
    var route_map: i64[PROMETHEUS_HARD_MAX_ROUTES] = [PROM_ROUTE_OTHER; PROMETHEUS_HARD_MAX_ROUTES];
    for i in frame.route_count {
        route_map[i] = prom_intern_route_buf(target, frame.routes[i].bytes, frame.routes[i].len);
    }
    for i in frame.series_count {
        let entry = frame.series[i];
        let mapped_host = if entry.host_idx >= 0 && entry.host_idx < frame.host_count {
            host_map[entry.host_idx]
        } else {
            PROM_HOST_OTHER
        };
        let mapped_route = if entry.route_idx >= 0 && entry.route_idx < frame.route_count {
            route_map[entry.route_idx]
        } else if entry.route_idx == PROM_ROUTE_UNMATCHED {
            PROM_ROUTE_UNMATCHED
        } else {
            PROM_ROUTE_OTHER
        };
        prom_add_series(target, PromSeriesEntry {
            host_idx: mapped_host,
            route_idx: mapped_route,
            frontend: entry.frontend,
            backend: entry.backend,
            status_class: entry.status_class,
            count: entry.count,
        });
    }
}
