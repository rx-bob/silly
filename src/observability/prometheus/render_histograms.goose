namespace silly;

import std;

import src.observability.prometheus.escape;
import src.observability.status.json;
import src.observability.status.types;

fn prom_phase_name(index: i64) -> const u8[:] {
    if index == 0 {
        return "total";
    }
    if index == 1 {
        return "request_head";
    }
    if index == 2 {
        return "request_body";
    }
    if index == 3 {
        return "request_receive";
    }
    if index == 4 {
        return "processing";
    }
    if index == 5 {
        return "response";
    }
    return "connection_setup";
}

fn prom_append_ms_as_seconds(out: u8[>..]&, cap: i64, value_ms: i64) -> bool {
    var tmp: u8[>..] = [];
    if value_ms < 0 {
        tmp.push('-');
        status_seconds(tmp, -value_ms);
    } else {
        status_seconds(tmp, value_ms);
    }
    return prom_append_text(out, cap, tmp);
}

fn prom_render_duration_histograms(out: u8[>..]&, cap: i64, durations: StatusHistogram[STATUS_PHASE_COUNT]&) -> bool {
    if !prom_append_text(out, cap,
        "# HELP silly_request_duration_seconds Request phase duration histogram in seconds.\n") {
            return false;
        }
    if !prom_append_text(out, cap, "# TYPE silly_request_duration_seconds histogram\n") {
        return false;
    }
    for phase_idx in STATUS_PHASE_COUNT {
        let phase = prom_phase_name(phase_idx);
        let hist .= durations[phase_idx];
        var cumulative: i64 = 0;
        var upper: i64 = 0;
        for bucket in STATUS_BUCKET_COUNT {
            cumulative = status_add(cumulative, hist.bins[bucket]);
            if bucket < STATUS_BUCKET_COUNT - 1 {
                if !prom_append_text(out, cap, "silly_request_duration_seconds_bucket{phase=\"")
                    || !prom_append_text(out, cap, phase)
                    || !prom_append_text(out, cap, "\",le=\"")
                    || !prom_append_ms_as_seconds(out, cap, upper)
                    || !prom_append_text(out, cap, "\"} ") {
                        return false;
                }
                var num: u8[>..] = [];
                format(num, cumulative);
                if !prom_append_text(out, cap, num) || !prom_append_byte(out, cap, '\n') {
                    return false;
                }
                upper = if upper == 0 {
                    1
                } else {
                    upper * 2
                };
            }
        }
        if !prom_append_text(out, cap, "silly_request_duration_seconds_bucket{phase=\"")
            || !prom_append_text(out, cap, phase)
            || !prom_append_text(out, cap, "\",le=\"+Inf\"} ") {
                return false;
        }
        var count_buf: u8[>..] = [];
        format(count_buf, hist.count);
        if !prom_append_text(out, cap, count_buf) || !prom_append_byte(out, cap, '\n') {
            return false;
        }
        if !prom_append_text(out, cap, "silly_request_duration_seconds_sum{phase=\"")
            || !prom_append_text(out, cap, phase)
            || !prom_append_text(out, cap, "\"} ")
            || !prom_append_ms_as_seconds(out, cap, hist.sum_ms)
            || !prom_append_byte(out, cap, '\n') {
                return false;
        }
        if !prom_append_text(out, cap, "silly_request_duration_seconds_count{phase=\"")
            || !prom_append_text(out, cap, phase)
            || !prom_append_text(out, cap, "\"} ")
            || !prom_append_text(out, cap, count_buf)
            || !prom_append_byte(out, cap, '\n') {
                return false;
        }
    }
    return true;
}
