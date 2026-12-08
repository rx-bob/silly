namespace silly;

import std;

import src.observability.status.view.markup;

const STATUS_ROW_KEYS: (const u8[:])[7] = ["owner", "listener", "connection", "request", "protocol", "phase", "age_ms"];
const STATUS_ROW_LABELS: (const u8[:])[7] = [
    "Worker", "Listener", "Connection", "Request", "Protocol", "Phase", "Age (ms)"
];

fn status_rows(out: StatusMarkup&, requests: JsonValue) {
    markup(out, "<section><h2>In-flight requests</h2><p>");
    status_number(out, "requests", "total_rows", requests);
    markup(out, " active · ");
    status_number(out, "requests", "omitted_rows", requests);
    markup(out, " omitted</p>");
    markup(out, "<div class='scroll'><table><thead><tr>");
    for label in STATUS_ROW_LABELS {
        markup(out, "<th scope='col'>");
        markup(out, label);
        markup(out, "</th>");
    }
    markup(out, "</tr></thead><tbody id='requests'>");
    var rows = json_array(json_member(requests, "rows").value);
    loop {
        let row = next_json_element(rows);
        if !row.present {
            break;
        }
        markup(out, "<tr>");
        for key in STATUS_ROW_KEYS {
            markup(out, "<td>");
            let value = status_value(row.value, key);
            status_text(out, if key == "age_ms" && value == "-1" {
                    "—"
                } else {
                    value
                });
            markup(out, "</td>");
        }
        markup(out, "</tr>");
    }
    markup(out, "</tbody></table></div></section>");
}

fn status_workers(out: StatusMarkup&, main: JsonValue) {
    markup(out, "<div id='workers'>");
    var owners = json_array(json_member(main, "owners").value);
    loop {
        let item = next_json_element(owners);
        if !item.present {
            break;
        }
        let used = status_value(item.value, "h2_pool_used");
        let capacity = status_value(item.value, "h2_pool_capacity");
        markup(out, "<div class='worker'><span>Worker ");
        status_text(out, status_value(item.value, "owner"));
        markup(out, "</span><meter aria-label='Occupied stream slots' min='0' max='");
        status_text(out, if capacity == "0" {
                "1"
            } else {
                capacity
            });
        markup(out, "' value='");
        status_text(out, used);
        markup(out, "'></meter><strong>");
        status_text(out, used);
        markup(out, " / ");
        status_text(out, capacity);
        markup(out, "</strong></div>");
    }
    markup(out, "</div>");
}

fn status_metric_rows(out: StatusMarkup&, data: JsonValue) {
    var fields = json_object(data);
    loop {
        let field = next_json_member(fields);
        if !field.present {
            break;
        }
        markup(out, "<tr><th scope='row'>");
        status_label(out, field.key);
        markup(out, "</th><td>");
        status_text(out, status_scalar(field.value));
        markup(out, "</td></tr>");
    }
}

fn status_durations(out: StatusMarkup&, root: JsonValue) {
    let group = json_member(root, "durations");
    if !group.present {
        return;
    }
    markup(out, "<section><h2>Duration distributions</h2>");
    if status_value(group.value, "enabled") != "true" {
        markup(out, "<p>Duration collection is off.</p></section>");
        return;
    }
    markup(out, "<div class='scroll'><table><thead><tr><th>Phase</th><th>Samples</th><th>p50 (s)</th><th>p99 (s)</th><th>Max (s)</th></tr></thead><tbody>");
    var phases = json_object(group.value);
    loop {
        let phase = next_json_member(phases);
        if !phase.present {
            break;
        }
        if phase.value.kind != JsonKind.Object {
            continue;
        }
        markup(out, "<tr><th scope='row'>");
        status_label(out, phase.key);
        markup(out, "</th>");
        let prefix = str("durations.", phase.key);
        let keys: (const u8[:])[4] = ["count", "p50", "p99", "max"];
        for key in keys {
            markup(out, "<td>");
            status_number(out, prefix, key, phase.value);
            markup(out, "</td>");
        }
        markup(out, "</tr>");
    }
    markup(out, "</tbody></table></div></section>");
}

fn status_metrics(out: StatusMarkup&, root: JsonValue, key: u8[:], title: u8[:]) {
    let data = json_member(root, key);
    if !data.present {
        return;
    }
    markup(out, "<section><h2>");
    markup(out, title);
    markup(out, "</h2><table><tbody data-metrics='");
    markup(out, key);
    markup(out, "'>");
    status_metric_rows(out, data.value);
    markup(out, "</tbody></table></section>");
}
