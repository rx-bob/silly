namespace standalone;

import silly from "../../..";

import os;

import yaml.nodes;
import yaml.paths;
import yaml.syntax;

fn yaml_json_flow(input: const u8[:]) -> bool {
    var start: i64 = 0;
    while start < input.len {
        let b = input[start];
        if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
            break;
        }
        start += 1;
    }
    if start == input.len || input[start] != '{' {
        return false;
    }
    var scratch: u8[>..] = [];
    let json = silly::parse_json(input, scratch, silly::JsonLimits {
            depth_max: 32,
            collection_max: 16384,
            ..
        });
    return json.error == silly::JsonError.None;
}

fn yaml_add_source(doc: YamlDocument&, path: const u8[:], canonical: const u8[:], input: const u8[:],
    parent: i64, depth: i64) -> i64 {
    let source = doc.sources.len;
    if input.len > 65536 || input.len > 1048576 - doc.source_bytes {
        if parent >= 0 {
            return yaml_issue(doc, parent, "YAML configuration byte limit exceeded");
        }
        return yaml_problem(doc, -1, 0, 1, 1, "configuration exceeds the 65536 byte limit");
    }
    let span = YamlSpan {
        start: doc.names.len,
        size: path.len
    };
    doc.names.append(path);
    let canonical_span = YamlSpan {
        start: doc.names.len,
        size: canonical.len
    };
    doc.names.append(canonical);
    doc.sources.push(YamlSource {
            json_flow: yaml_json_flow(input),
            path: span,
            canonical: canonical_span,
            node_start: doc.nodes.len,
            parent: parent,
            depth: depth,
            ..
        });
    doc.source_bytes += input.len;
    if !silly::valid_utf8(input) {
        return yaml_problem(doc, source, 0, 1, 1, "invalid UTF-8 in YAML document");
    }
    for i in input.len {
        let b = input[i];
        if b < 32 && b != '\n' && b != '\r' && b != '\t' {
            return yaml_problem(doc, source, i, 1, 1, "invalid control byte in YAML document");
        }
    }
    let id = yaml_document_syntax(doc, source, input);
    doc.sources[source].root = id;
    doc.sources[source].node_count = doc.nodes.len - doc.sources[source].node_start;
    return id;
}

fn yaml_include(doc: YamlDocument&, id: i64) -> i64 {
    if !yaml_step(doc, id) {
        return -1;
    }
    let value = yaml_text(doc, id);
    if value.len == 0 || value.len > 4096 {
        return yaml_issue(doc, id, "invalid !file path");
    }
    for b in value {
        if b == 0 {
            return yaml_issue(doc, id, "invalid !file path");
        }
    }
    let depth = doc.sources[doc.nodes[id].source].depth + 1;
    if depth > 32 {
        return yaml_issue(doc, id, "YAML included document depth exceeded");
    }
    var canonical: u8[..4096] = [];
    if !yaml_canonical_path(value, canonical) {
        return yaml_issue(doc, id, "cannot read !file document");
    }
    for index in doc.sources.len {
        if !yaml_step(doc, id) {
            return -1;
        }
        let span = doc.sources[index].canonical;
        if doc.names[span.start..span.start + span.size] == canonical {
            return doc.sources[index].root;
        }
    }
    if doc.sources.len >= 64 {
        return yaml_issue(doc, id, "YAML included document limit exceeded");
    }
    var path: u8[..4096] = [];
    path.append(value);
    var input: u8[>..] = [];
    let left = min(65536, 1048576 - doc.source_bytes);
    let count = read_file(path, 0, left + 1, input);
    if count < 0 {
        return yaml_issue(doc, id, "cannot read !file document");
    }
    return yaml_add_source(doc, path, canonical, input, id, depth);
}

fn yaml_environment(doc: YamlDocument&, id: i64) -> bool {
    let span = doc.nodes[id].text;
    let name = yaml_bytes(doc, span);
    if name.len == 0 {
        yaml_issue(doc, id, "empty !env variable name");
        return false;
    }
    for b in name {
        if b == 0 || b == '=' {
            yaml_issue(doc, id, "invalid !env variable name");
            return false;
        }
    }
    for entry in doc.environment {
        if !yaml_step(doc, id) {
            return false;
        }
        if yaml_bytes(doc, entry.name) == name {
            doc.nodes[id].text = entry.value;
            return true;
        }
    }
    var bytes: u8[>..] = [];
    env(name, bytes);
    if bytes.len > 1048576 - doc.data.len || !silly::valid_utf8(bytes) {
        yaml_issue(doc, id, "invalid or oversized environment scalar");
        return false;
    }
    let value = YamlSpan {
        start: doc.data.len,
        size: bytes.len
    };
    doc.data.append(bytes);
    doc.environment.push(YamlEnv {
            name: span,
            value: value
        });
    doc.nodes[id].text = value;
    return true;
}

fn yaml_targets(doc: YamlDocument&) -> bool {
    var id: i64 = 0;
    while id < doc.nodes.len {
        let node = doc.nodes[id];
        if node.tag != YamlTag.None && node.kind != YamlKind.Scalar {
            yaml_issue(doc, id, "YAML tags require a scalar argument");
            return false;
        }
        if node.tag == YamlTag.Include {
            let target = yaml_include(doc, id);
            if target < 0 {
                return false;
            }
            doc.nodes[id].target = target;
        } else if node.tag == YamlTag.Alias {
            var target: i64 = -1;
            for anchor in doc.anchors {
                if !yaml_step(doc, id) {
                    return false;
                }
                if anchor.source == node.source && anchor.target < id
                    && yaml_bytes(doc, anchor.name) == yaml_text(doc, id) {
                    target = anchor.target;
                    break;
                }
            }
            if target < 0 {
                yaml_issue(doc, id, "unresolved YAML alias");
                return false;
            }
            doc.nodes[id].target = target;
        } else if node.tag == YamlTag.Environment && !yaml_environment(doc, id) {
            return false;
        }
        id += 1;
    }
    return true;
}
