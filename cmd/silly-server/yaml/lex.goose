namespace standalone;

import silly from "../../..";

import std;

import yaml.nodes;

fn yaml_peek(c: YamlCursor&) -> u8 {
    if c.at == c.input.len {
        return 0;
    }
    return c.input[c.at];
}

fn yaml_take(c: YamlCursor&) -> u8 {
    let b = yaml_peek(c);
    if b == 0 {
        return 0;
    }
    c.at += 1;
    if b == '\n' || (b == '\r' && yaml_peek(c) != '\n') {
        c.line += 1;
        c.column = 1;
    } else {
        c.column += 1;
    }
    return b;
}

fn yaml_space(b: u8) -> bool {
    return b == ' ' || b == '\t';
}

fn yaml_break(b: u8) -> bool {
    return b == 0 || b == '\n' || b == '\r';
}

fn yaml_gap(c: YamlCursor&) {
    while yaml_space(yaml_peek(c)) {
        yaml_take(c);
    }
}

fn yaml_skip_comment(c: YamlCursor&) {
    if yaml_peek(c) == '#' {
        while !yaml_break(yaml_peek(c)) {
            yaml_take(c);
        }
    }
}

fn yaml_layout(doc: YamlDocument&, c: YamlCursor&) -> i64 {
    while c.at < c.input.len {
        while yaml_peek(c) == ' ' {
            yaml_take(c);
        }
        if yaml_peek(c) == '\t' {
            return yaml_bad(doc, c, "tab in YAML indentation");
        }
        yaml_skip_comment(c);
        if !yaml_break(yaml_peek(c)) {
            return c.column - 1;
        }
        yaml_take(c);
    }
    return -1;
}

fn yaml_endline(doc: YamlDocument&, c: YamlCursor&) -> bool {
    yaml_gap(c);
    yaml_skip_comment(c);
    if !yaml_break(yaml_peek(c)) {
        yaml_bad(doc, c, "unexpected text after YAML value");
        return false;
    }
    while yaml_peek(c) == '\n' || yaml_peek(c) == '\r' {
        yaml_take(c);
    }
    return true;
}

fn yaml_flow_gap(c: YamlCursor&) {
    while c.at < c.input.len {
        yaml_gap(c);
        yaml_skip_comment(c);
        if !yaml_break(yaml_peek(c)) {
            return;
        }
        yaml_take(c);
    }
}

fn yaml_sep(c: YamlCursor&, width: i64) -> bool {
    if width >= c.input.len - c.at {
        return true;
    }
    let b = c.input[c.at + width];
    return yaml_space(b) || yaml_break(b);
}

fn yaml_marker(c: YamlCursor&, marker: const u8[:]) -> bool {
    return c.column == 1 && c.input.len - c.at >= 3 && c.input[c.at..c.at + 3] == marker && yaml_sep(c, 3);
}

fn yaml_map_ahead(c: YamlCursor&) -> bool {
    var quote: u8 = 0;
    var at = c.at;
    while at < c.input.len {
        let b = c.input[at];
        if yaml_break(b) {
            return false;
        }
        if quote != 0 {
            if b == '\\' && quote == '"' && at + 1 < c.input.len {
                at += 1;
            } else if b == quote {
                quote = 0;
            }
        } else if b == '"' || b == '\'' {
            quote = b;
        } else if b == '{' || b == '[' || (b == '#' && (at == c.at || yaml_space(c.input[at - 1]))) {
            return false;
        } else if b == ':' && (at + 1 == c.input.len || yaml_break(c.input[at + 1]) || yaml_space(c.input[at + 1])) {
            return true;
        }
        at += 1;
    }
    return false;
}

fn yaml_quoted(doc: YamlDocument&, c: YamlCursor&, id: i64) -> bool {
    let start = c.at;
    let quote = yaml_take(c);
    doc.nodes[id].quoted = true;
    var value: u8[>..] = [];
    if quote == '"' {
        let scan = silly::json_scan_string(c.input, start);
        if scan.error != silly::JsonError.None {
            yaml_bad(doc, c, "invalid double-quoted YAML scalar");
            return false;
        }
        let decoded = silly::parse_json(c.input[start..scan.end], value);
        if decoded.error != silly::JsonError.None {
            yaml_bad(doc, c, "invalid YAML string escape");
            return false;
        }
        let scalar = silly::json_string(decoded.value).value;
        doc.nodes[id].text = yaml_span(doc, c, scalar);
        while c.at < scan.end {
            yaml_take(c);
        }
        return doc.error.len == 0;
    }
    while !yaml_break(yaml_peek(c)) {
        let b = yaml_take(c);
        if b == quote {
            if yaml_peek(c) != quote {
                doc.nodes[id].text = yaml_span(doc, c, value);
                return doc.error.len == 0;
            }
            yaml_take(c);
        }
        value.push(b);
    }
    yaml_bad(doc, c, "unterminated quoted YAML scalar");
    return false;
}

fn yaml_scalar(doc: YamlDocument&, c: YamlCursor&, id: i64, key: bool, flow: bool) -> bool {
    let first = yaml_peek(c);
    if first == '"' || first == '\'' {
        return yaml_quoted(doc, c, id);
    }
    if first == '|' || first == '>' || first == '%' || first == '@' || first == '`'
        || first == '?' || first == '!' || first == '&' || first == '*' {
        yaml_bad(doc, c, "unsupported YAML scalar form");
        return false;
    }
    let start = c.at;
    var size: i64 = 0;
    while !yaml_break(yaml_peek(c)) {
        let b = yaml_peek(c);
        if b == '#' && (c.at == start || yaml_space(c.input[c.at - 1])) {
            break;
        }
        if flow && (b == ',' || b == '}' || b == ']') {
            break;
        }
        if b == ':' && (yaml_sep(c, 1) || (flow && key && c.at + 1 < c.input.len
            && (c.input[c.at + 1] == '{' || c.input[c.at + 1] == '['))) {
            break;
        }
        yaml_take(c);
        if !yaml_space(b) {
            size = c.at - start;
        }
    }
    if size == 0 {
        yaml_bad(doc, c, "expected YAML scalar");
        return false;
    }
    doc.nodes[id].text = yaml_span(doc, c, c.input[start..start + size]);
    return doc.error.len == 0;
}
