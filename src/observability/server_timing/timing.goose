namespace silly;

import quill from "../../../vendors/quill";

import std;

struct ProxyTimingFacts {
    start_ms: i64 = -1,
    ready_ms: i64 = -1,
    sent_ms: i64 = -1,
    response_ms: i64 = -1,
    complete_ms: i64 = -1,
}

struct TimingFacts {
    accepted_ms: i64 = -1,
    request_ms: i64 = -1,
    head_ms: i64 = -1,
    body_ms: i64 = -1,
    final_ms: i64 = -1,
    terminal_ms: i64 = -1,
    proxy: ProxyTimingFacts = ProxyTimingFacts {
    },
}

let EMPTY_TIMING_FACTS: TimingFacts[0] = [];

fn timing_snapshot(storage: TimingFacts[:]) -> TimingFacts {
    return if storage.len > 0 {
        storage[0]
    } else {
        TimingFacts {
        }
    };
}

fn reset_timing(storage: TimingFacts[:]) {
    if storage.len > 0 {
        storage[0] = TimingFacts {
        };
    }
}

fn share_access_timing(connection: Connection&) {
    if connection.timing.len > 0 && connection.timing[0].request_ms == connection.turn_ms
        && connection.timing[0].request_ms >= 0 && connection.access_started_us >= 0 {
        connection.timing[0].request_ms = connection.access_started_us / 1000;
    }
}

fn server_timing_enabled<A, S>(ctx: Context<A, S> & ) -> bool {
    return ctx.request.server_timing != ServerTiming.Off;
}

fn timing_clock() -> i64 {
    let stamp = silly_transport::monotonic_ms();
    return if stamp.status == silly_transport::IoStatus.Ready {
        stamp.count
    } else {
        -1
    };
}

fn timing_metric(out: u8[>..]&, name: const u8[:], start: i64, end: i64) {
    if start < 0 || end < start {
        return;
    }
    if out.len > 0 {
        out.append(", ");
    }
    out.append(name);
    out.append(";dur=");
    out.append(str(end - start));
}

fn timing_early(facts: TimingFacts) -> u8[>..] {
    var out: u8[>..] = [];
    timing_metric(out, "connect", facts.accepted_ms, facts.request_ms);
    timing_metric(out, "request-header", facts.request_ms, facts.head_ms);
    timing_metric(out, "request-body", facts.head_ms, facts.body_ms);
    timing_metric(out, "request-total", facts.request_ms, facts.body_ms);
    timing_metric(out, "process", facts.body_ms, facts.final_ms);
    timing_metric(out, "proxy.idle", facts.request_ms, facts.proxy.start_ms);
    timing_metric(out, "proxy.connect", facts.proxy.start_ms, facts.proxy.ready_ms);
    timing_metric(out, "proxy.request", facts.proxy.ready_ms, facts.proxy.sent_ms);
    timing_metric(out, "proxy.process", facts.proxy.sent_ms, facts.proxy.response_ms);
    return out;
}

fn timing_late(facts: TimingFacts) -> u8[>..] {
    var out: u8[>..] = [];
    timing_metric(out, "response", facts.final_ms, facts.terminal_ms);
    timing_metric(out, "total", facts.request_ms, facts.terminal_ms);
    timing_metric(out, "proxy.response", facts.proxy.response_ms, facts.proxy.complete_ms);
    timing_metric(out, "proxy.total", facts.proxy.ready_ms, facts.proxy.complete_ms);
    return out;
}

const TIMING_TRAILER_RESERVE: i64 = 160;

fn prepare_timed_h1_head(out: u8[>..]&, response: Response&, options: ResponseWireOptions,
    cap: i64, connection: Connection&, stamp: i64 = -1) -> ResponseWirePlan {
    return prepare_timed_h1_head_with(out, response, options, cap, connection, stamp, timing_clock, timing_early);
}

fn prepare_timed_h1_head_with<Clock, Render>(out: u8[>..]&, response: Response&, options: ResponseWireOptions,
    cap: i64, connection: Connection&, stamp: i64) -> ResponseWirePlan {
    if connection.response_policy.server_timing == ServerTiming.Off || connection.timing.len == 0 {
        return prepare_response_head(out, response, options, cap);
    }
    connection.timing[0].final_ms = if stamp >= 0 {
        stamp
    } else {
        Clock()
    };
    connection.timing_pending = false;
    connection.timing_head_bytes = 0;
    let base = plan_response_wire(response, options);
    if base.error != ResponseError.None {
        return base;
    }
    let early = Render(connection.timing[0]);
    var selected = options;
    let header_ok = response.header_fields.len < response.limits.header_count_max
        && early.len + 13 <= response.limits.header_bytes_max - response.header_bytes.len
        && early.len + 17 <= response.limits.header_line_bytes_max;
    if header_ok {
        selected.timing_value = early;
    }
    let early_bytes = if selected.timing_value.len > 0 {
        13 + selected.timing_value.len
    } else {
        0
    };
    let trailer_ok = options.http_minor == 1 && response_trailer_eligible(response.status, options.request_method)
        && (base.framing == ResponseFraming.Chunked || connection.response_policy.server_timing == ServerTiming.Enforce)
        && response.header_fields.len + (if early_bytes > 0 {
            1
        } else {
            0
        }) < response.limits.header_count_max
        && TIMING_TRAILER_RESERVE <= response.limits.header_bytes_max - response.header_bytes.len - early_bytes
        && TIMING_TRAILER_RESERVE <= response.limits.header_line_bytes_max;
    if trailer_ok {
        selected.timing_trailer = true;
        let plan = prepare_response_head(out, response, selected, cap);
        let reserve = timing_h1_terminal_reserve(response, plan.body_bytes, cap);
        if plan.error == ResponseError.None && reserve <= cap - out.len {
            connection.timing_pending = true;
            connection.timing_head_bytes = early_bytes;
            connection.timing_cap = cap;
            return plan;
        }
        out.clear();
        selected.timing_trailer = false;
    }
    let plan = prepare_response_head(out, response, selected, cap);
    if plan.error == ResponseError.None && out.len <= cap {
        connection.timing_head_bytes = early_bytes;
        return plan;
    }
    out.clear();
    return prepare_response_head(out, response, options, cap);
}

fn timing_h1_terminal_reserve(response: Response&, body_bytes: i64, cap: i64) -> i64 {
    var reserve = TIMING_TRAILER_RESERVE;
    if response.mode == ResponseBodyMode.Buffered {
        var ending: u8[>..] = [];
        let end_error = write_response_trailer_end(ending,
            response.header_fields[response_head_count(response)..], response.header_bytes, cap);
        if end_error == ResponseError.None {
            reserve += ending.len + (if body_bytes > 0 {
                    20
                } else {
                    0
                });
        } else {
            reserve = cap;
        }
    }
    return reserve;
}

fn observe_timing_storage(options: ServerOptions, h2: bool, count: i64) {
    if options.http2_test_observations && quill::enabled(options.resolved_logger, quill::INFO) {
        options.resolved_logger.info("server timing storage") {
            event =>
            event.text("transport", if h2 {
                    "h2"
                } else {
                    "h1"
                });
            event.int("slots", count);
        };
    }
}
