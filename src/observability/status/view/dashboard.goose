namespace silly;

import std;

import src.observability.status.view.selection;
import src.observability.status.view.table;
import src.routing.types.route_match;

const STATUS_STYLE: const u8[:] = embed_file("dashboard.css");
const STATUS_SCRIPT: const u8[:] = embed_file("dashboard.js");

fn status_link(out: StatusMarkup&, target: u8[:], modules: i64) {
    let path = route_request_path(target);
    var last: i64 = 0;
    for i in path.len {
        if path[i] == '/' {
            last = i + 1;
        }
    }
    markup(out, "./");
    if last < path.len {
        status_text(out, path[last..]);
        markup(out, "/");
    }
    markup(out, "json?show=");
    var first = true;
    for i in STATUS_NAMES.len {
        if (modules & (1 << i)) != 0 {
            if !first {
                markup(out, ",");
            }
            markup(out, STATUS_NAMES[i]);
            first = false;
        }
    }
}

fn status_fact(out: StatusMarkup&, main: JsonValue, key: u8[:], label: u8[:]) {
    markup(out, "<div><dt>");
    markup(out, label);
    markup(out, "</dt><dd>");
    status_number(out, "main", key, main);
    markup(out, "</dd></div>");
}

fn status_capacity(out: StatusMarkup&, main: JsonValue) {
    markup(out, "<section class='capacity'><h2>HTTP/2 stream capacity</h2>");
    status_workers(out, main);
    markup(out, "<dl>");
    status_fact(out, main, "h2_running", "Running requests");
    status_fact(out, main, "h2_streaming", "Streaming requests");
    status_fact(out, main, "h2_pending", "Waiting for admission");
    status_fact(out, main, "h2_at_open_limit", "Connections at open limit");
    status_fact(out, main, "h2_at_running_limit", "Connections at running limit");
    status_fact(out, main, "h2_at_streaming_limit", "Connections at streaming limit");
    markup(out, "</dl></section><section class='drains'><h2>Unfinished drains</h2><dl>");
    status_fact(out, main, "drain_announcement", "Announcing");
    status_fact(out, main, "drain_final", "Sending final GOAWAY");
    status_fact(out, main, "drain_half_closed", "Half-closed");
    status_fact(out, main, "drain_outstanding", "Outstanding streams");
    status_fact(out, main, "drain_oldest_ms", "Oldest drain (ms)");
    markup(out, "</dl></section>");
}

fn status_dashboard(bytes: u8[>..]&, limit: i64, data: u8[:], target: u8[:], modules: i64) -> bool {
    var scratch: u8[>..] = [];
    let doc = parse_json(data, scratch);
    if doc.error != JsonError.None {
        return false;
    }
    var out = StatusMarkup {
        bytes: bytes,
        limit: limit,
        ..
    };
    markup(out, "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>Server status · Silly</title><style>");
    markup(out, STATUS_STYLE);
    markup(out, "</style></head><body><main><header><div class='title'><h1>Server status</h1>");
    markup(out, "<p id='coverage' role='status'>");
    markup(out, if status_value(doc.value, "complete") == "true" {
            "Complete snapshot"
        } else {
            "Partial snapshot"
        });
    markup(out, " · ");
    status_text(out, status_value(doc.value, "owners_present"));
    markup(out, " / ");
    status_text(out, status_value(doc.value, "owners_expected"));
    markup(out, " workers · ");
    let age = status_value(doc.value, "age_ms");
    if age == "-1" {
        markup(out, "age unavailable");
    } else {
        status_text(out, age);
        markup(out, " ms old");
    }
    markup(out, " · missing ");
    status_text(out, json_member(doc.value, "missing").value.raw);
    markup(out, " · stale ");
    status_text(out, json_member(doc.value, "stale").value.raw);
    markup(out, "</p></div><nav aria-label='Snapshot actions'><button id='pause' hidden>Pause</button><button id='refresh' hidden>Refresh</button><a id='json' href='");
    status_link(out, target, modules);
    markup(out, "'>View JSON</a></nav></header><div class='overview'>");
    if modules == 0 {
        markup(out, "<p>No status modules selected.</p>");
    }
    let main = json_member(doc.value, "main");
    if main.present {
        status_capacity(out, main.value);
    }
    markup(out, "</div>");
    let requests = json_member(doc.value, "requests");
    if requests.present {
        status_rows(out, requests.value);
    }
    markup(out, "<div class='modules'>");
    if main.present {
        markup(out, "<section><h2>Server</h2><dl>");
        status_fact(out, main.value, "uptime_ms", "Uptime (ms)");
        status_fact(out, main.value, "connections", "Connections");
        status_fact(out, main.value, "connection_limit", "Connection limit");
        status_fact(out, main.value, "h1", "HTTP/1 connections");
        status_fact(out, main.value, "h2", "HTTP/2 connections");
        markup(out, "</dl></section>");
    }
    status_metrics(out, doc.value, "events", "Events");
    status_durations(out, doc.value);
    status_metrics(out, doc.value, "memory", "Memory");
    status_metrics(out, doc.value, "ssl", "TLS");
    markup(out, "</div></main><script>");
    markup(out, STATUS_SCRIPT);
    markup(out, "</script></body></html>");
    return out.ok;
}
