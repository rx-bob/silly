namespace standalone;

enum YamlKind {
    Scalar,
    Mapping,
    Sequence
}
enum YamlTag {
    None,
    Include,
    Environment,
    Alias
}
struct YamlSpan {
    start: i64 = 0,
    size: i64 = 0
}
struct YamlNode {
    kind: YamlKind = YamlKind.Scalar,
    text: YamlSpan = YamlSpan {
    },
    source: i64 = 0,
    quoted: bool = false,
    line: i64 = 1,
    column: i64 = 1,
    offset: i64 = 0,
    first: i64 = -1,
    last: i64 = -1,
    tag: YamlTag = YamlTag.None,
    target: i64 = -1,
    state: i32 = 0,
}
struct YamlEdge {
    key: i64 = -1,
    value: i64 = -1,
    next: i64 = -1
}
struct YamlSource {
    json_flow: bool = false,
    path: YamlSpan,
    canonical: YamlSpan,
    node_start: i64 = 0,
    node_count: i64 = 0,
    height: i64 = -1,
    visiting: bool = false,
    root: i64 = -1,
    parent: i64 = -1,
    depth: i64 = 0
}
struct YamlAnchor {
    name: YamlSpan,
    source: i64,
    target: i64
}
struct YamlEnv {
    name: YamlSpan,
    value: YamlSpan
}
root struct YamlDocument {
    root: i64 = -1,
    nodes: YamlNode[>..] = [],
    edges: YamlEdge[>..] = [],
    data: u8[>..] = [],
    names: u8[>..] = [],
    sources: YamlSource[>..] = [],
    anchors: YamlAnchor[>..] = [],
    environment: YamlEnv[>..] = [],
    error: const u8[:] = "",
    error_path: u8[..4096] = [],
    error_parent_path: u8[..4096] = [],
    error_parent_line: i64 = 0,
    error_line: i64 = 1,
    error_column: i64 = 1,
    error_offset: i64 = 0,
    source_bytes: i64 = 0,
    steps: i64 = 0,
    steps_max: i64 = 65536,
}
struct YamlCursor {
    input: const u8[:],
    source: i64,
    at: i64 = 0,
    line: i64 = 1,
    column: i64 = 1,
}
fn yaml_bytes(doc: YamlDocument&, span: YamlSpan) -> const u8[:] {
    return doc.data[span.start..span.start + span.size];
}

fn yaml_text(doc: YamlDocument&, id: i64) -> const u8[:] {
    return yaml_bytes(doc, doc.nodes[id].text);
}

fn yaml_filename(doc: YamlDocument&, source: i64) -> const u8[:] {
    let path = doc.sources[source].path;
    return doc.names[path.start..path.start + path.size];
}

fn yaml_source(doc: YamlDocument&, id: i64) -> const u8[:] {
    return yaml_filename(doc, doc.nodes[id].source);
}

fn yaml_problem(doc: YamlDocument&, source: i64, offset: i64, line: i64, column: i64,
    message: const u8[:]) -> i64 {
    if doc.error.len == 0 {
        doc.error = message;
        doc.error_offset = offset;
        doc.error_line = line;
        doc.error_column = column;
        if source >= 0 {
            doc.error_path.append(yaml_filename(doc, source));
            let parent = doc.sources[source].parent;
            if parent >= 0 {
                doc.error_parent_path.append(yaml_source(doc, parent));
                doc.error_parent_line = doc.nodes[parent].line;
            }
        }
    }
    return -1;
}

fn yaml_bad(doc: YamlDocument&, c: YamlCursor&, message: const u8[:]) -> i64 {
    return yaml_problem(doc, c.source, c.at, c.line, c.column, message);
}

fn yaml_issue(doc: YamlDocument&, id: i64, message: const u8[:]) -> i64 {
    let node = doc.nodes[id];
    return yaml_problem(doc, node.source, node.offset, node.line, node.column, message);
}

fn yaml_step(doc: YamlDocument&, id: i64) -> bool {
    if doc.steps >= doc.steps_max {
        yaml_issue(doc, id, "YAML resolution work limit exceeded");
        return false;
    }
    doc.steps += 1;
    return true;
}

fn yaml_span(doc: YamlDocument&, c: YamlCursor&, value: const u8[:]) -> YamlSpan {
    let span = YamlSpan {
        start: doc.data.len,
        size: value.len
    };
    if value.len > 1048576 - doc.data.len {
        yaml_bad(doc, c, "YAML decoded byte limit exceeded");
        return YamlSpan {
        };
    }
    doc.data.append(value);
    return span;
}

fn yaml_node(doc: YamlDocument&, c: YamlCursor&, kind: YamlKind) -> i64 {
    if doc.nodes.len >= 16384 {
        return yaml_bad(doc, c, "YAML node limit exceeded");
    }
    let id = doc.nodes.len;
    doc.nodes.push(YamlNode {
            kind: kind,
            source: c.source,
            line: c.line,
            column: c.column,
            offset: c.at,
            ..
        });
    return id;
}

fn yaml_link(doc: YamlDocument&, owner: i64, key: i64, value: i64) {
    let index = doc.edges.len;
    doc.edges.push(YamlEdge {
            key: key,
            value: value,
            ..
        });
    let last = doc.nodes[owner].last;
    if last < 0 {
        doc.nodes[owner].first = index;
    } else {
        doc.edges[last].next = index;
    }
    doc.nodes[owner].last = index;
}
