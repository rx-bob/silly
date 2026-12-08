namespace silly;

import std;

import src.json.core.json_view_iter;
import src.response.html;

struct StatusMarkup {
    bytes: u8[>..]&,
    limit: i64,
    ok: bool = true,
}

fn markup(out: StatusMarkup&, text: u8[:]) {
    if !out.ok {
        return;
    }
    if text.len > out.limit - out.bytes.len {
        out.ok = false;
        return;
    }
    out.bytes.append(text);
}

fn status_text(out: StatusMarkup&, text: u8[:]) {
    var start: i64 = 0;
    for index in text.len {
        let entity = html_entity(text[index], true);
        if entity.len > 0 {
            markup(out, text[start..index]);
            markup(out, entity);
            start = index + 1;
        }
    }
    markup(out, text[start..]);
}

fn status_scalar(value: JsonValue) -> const u8[:] {
    if value.kind == JsonKind.String {
        return json_string(value).value;
    }
    if value.kind == JsonKind.Number || value.kind == JsonKind.Bool {
        return value.raw;
    }
    return "—";
}

fn status_value(parent: JsonValue, name: u8[:]) -> const u8[:] {
    return status_scalar(json_member(parent, name).value);
}

fn status_label(out: StatusMarkup&, name: u8[:]) {
    var start: i64 = 0;
    for i in name.len {
        if name[i] == '_' {
            status_text(out, name[start..i]);
            markup(out, " ");
            start = i + 1;
        }
    }
    status_text(out, name[start..]);
}

fn status_number(out: StatusMarkup&, group: u8[:], key: u8[:], data: JsonValue) {
    markup(out, "<b data-value='");
    status_text(out, group);
    if group.len != 0 {
        markup(out, ".");
    }
    status_text(out, key);
    markup(out, "'>");
    status_text(out, status_value(data, key));
    markup(out, "</b>");
}
