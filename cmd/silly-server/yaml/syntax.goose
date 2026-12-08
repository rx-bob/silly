namespace standalone;

import yaml.lex;
import yaml.nodes;

fn yaml_name(doc: YamlDocument&, c: YamlCursor&, key: bool) -> YamlSpan {
    let at = c.at;
    while !yaml_break(yaml_peek(c)) {
        let b = yaml_peek(c);
        if yaml_space(b) || b == ',' || b == ']' || b == '}' || b == '{' || b == '[' || (key && b == ':') {
            break;
        }
        yaml_take(c);
    }
    if at == c.at {
        yaml_bad(doc, c, "expected YAML property name");
    }
    return yaml_span(doc, c, c.input[at..c.at]);
}

fn yaml_properties(doc: YamlDocument&, c: YamlCursor&, id: i64) -> bool {
    var anchored = false;
    while yaml_peek(c) == '&' || yaml_peek(c) == '!' {
        let marker = yaml_take(c);
        let name = yaml_name(doc, c, false);
        if doc.error.len > 0 {
            return false;
        }
        if marker == '&' {
            if anchored {
                yaml_bad(doc, c, "duplicate YAML anchor property");
                return false;
            }
            for anchor in doc.anchors {
                if !yaml_step(doc, id) {
                    return false;
                }
                if anchor.source == c.source && yaml_bytes(doc, anchor.name) == yaml_bytes(doc, name) {
                    yaml_bad(doc, c, "duplicate YAML anchor name");
                    return false;
                }
            }
            anchored = true;
            doc.anchors.push(YamlAnchor {
                    name: name,
                    source: c.source,
                    target: id
                });
        } else {
            if doc.nodes[id].tag != YamlTag.None {
                yaml_bad(doc, c, "duplicate YAML tag");
                return false;
            }
            let strname = yaml_bytes(doc, name);
            if strname == "file" {
                doc.nodes[id].tag = YamlTag.Include;
            } else if strname == "env" {
                doc.nodes[id].tag = YamlTag.Environment;
            } else {
                yaml_bad(doc, c, "unsupported YAML tag");
                return false;
            }
        }
        yaml_gap(c);
    }
    return true;
}

fn yaml_key(doc: YamlDocument&, c: YamlCursor&, flow: bool) -> i64 {
    let key = yaml_node(doc, c, YamlKind.Scalar);
    if key < 0 || !yaml_scalar(doc, c, key, true, flow) {
        return -1;
    }
    yaml_gap(c);
    if yaml_peek(c) != ':' {
        return yaml_bad(doc, c, "expected YAML mapping colon");
    }
    yaml_take(c);
    yaml_gap(c);
    return key;
}

recursive fn yaml_inline(doc: YamlDocument&, c: YamlCursor&, id: i64, depth: i64, flow: bool) -> bool {
    if depth > 32 {
        yaml_bad(doc, c, "YAML structure depth exceeded");
        return false;
    }
    let b = yaml_peek(c);
    if b == '*' {
        if doc.nodes[id].tag != YamlTag.None {
            yaml_bad(doc, c, "tagged alias is unsupported");
            return false;
        }
        yaml_take(c);
        doc.nodes[id].tag = YamlTag.Alias;
        doc.nodes[id].text = yaml_name(doc, c, false);
        return doc.error.len == 0;
    }
    if b != '[' && b != '{' {
        return yaml_scalar(doc, c, id, false, flow);
    }
    let mapping = b == '{';
    let close = if mapping {
        '}'
    } else {
        ']'
    };
    doc.nodes[id].kind = if mapping {
        YamlKind.Mapping
    } else {
        YamlKind.Sequence
    };
    yaml_take(c);
    yaml_flow_gap(c);
    while yaml_peek(c) != close {
        var key: i64 = -1;
        if mapping {
            key = yaml_key(doc, c, true);
            if key < 0 {
                return false;
            }
            yaml_flow_gap(c);
        }
        let value = yaml_node(doc, c, YamlKind.Scalar);
        if value < 0 || !yaml_properties(doc, c, value) || !yaml_inline(doc, c, value, depth + 1, true) {
            return false;
        }
        yaml_link(doc, id, key, value);
        yaml_flow_gap(c);
        if yaml_peek(c) == close {
            break;
        }
        if yaml_peek(c) != ',' {
            yaml_bad(doc, c, "expected comma or end of YAML collection");
            return false;
        }
        yaml_take(c);
        yaml_flow_gap(c);
    }
    yaml_take(c);
    return true;
}

recursive fn yaml_block_slot(doc: YamlDocument&, c: YamlCursor&, parent_indent: i64,
    depth: i64, indentless: bool) -> i64 {
    let id = yaml_node(doc, c, YamlKind.Scalar);
    if id < 0 || !yaml_properties(doc, c, id) {
        return -1;
    }
    if depth > 32 {
        return yaml_bad(doc, c, "YAML structure depth exceeded");
    }
    if yaml_break(yaml_peek(c)) || yaml_peek(c) == '#' {
        if !yaml_endline(doc, c) {
            return -1;
        }
        let indent = yaml_layout(doc, c);
        let list_child = indentless && yaml_peek(c) == '-' && yaml_sep(c, 1);
        if indent < parent_indent || (indent == parent_indent && !list_child) {
            return id;
        }
    }
    let indent = c.column - 1;
    let sequence = yaml_peek(c) == '-' && yaml_sep(c, 1);
    let mapping = !sequence && yaml_map_ahead(c);
    if mapping || sequence {
        doc.nodes[id].kind = if mapping {
            YamlKind.Mapping
        } else {
            YamlKind.Sequence
        };
        while c.at < c.input.len && c.column - 1 == indent {
            if yaml_marker(c, "---") || yaml_marker(c, "...") {
                break;
            }
            var key: i64 = -1;
            if mapping {
                key = yaml_key(doc, c, false);
                if key < 0 {
                    return -1;
                }
            } else {
                if yaml_peek(c) != '-' || !yaml_sep(c, 1) {
                    break;
                }
                yaml_take(c);
                yaml_gap(c);
            }
            let child = yaml_block_slot(doc, c, indent, depth + 1, mapping);
            if child < 0 {
                return -1;
            }
            yaml_link(doc, id, key, child);
            let next_indent = yaml_layout(doc, c);
            if next_indent > indent {
                return yaml_bad(doc, c, "unexpected YAML indentation");
            }
        }
    } else {
        if !yaml_inline(doc, c, id, depth, false) || !yaml_endline(doc, c) {
            return -1;
        }
    }
    return id;
}

fn yaml_document_syntax(doc: YamlDocument&, source: i64, input: const u8[:]) -> i64 {
    var c = YamlCursor {
        input: input,
        source: source,
        ..
    };
    if input.len >= 3 && input[0] == 239 && input[1] == 187 && input[2] == 191 {
        c.at = 3;
    }
    yaml_layout(doc, c);
    if yaml_marker(c, "---") {
        for _ in 3 {
            yaml_take(c);
        }
        if !yaml_endline(doc, c) {
            return -1;
        }
        yaml_layout(doc, c);
    }
    if c.at >= input.len || yaml_marker(c, "...") || yaml_marker(c, "---") {
        return yaml_bad(doc, c, "expected YAML document");
    }
    let root = yaml_block_slot(doc, c, -1, 0, false);
    if root < 0 {
        return -1;
    }
    yaml_layout(doc, c);
    if yaml_marker(c, "...") {
        for _ in 3 {
            yaml_take(c);
        }
        if !yaml_endline(doc, c) {
            return -1;
        }
        yaml_layout(doc, c);
    }
    if c.at != input.len {
        return yaml_bad(doc, c, "multiple or trailing YAML documents");
    }
    return root;
}
