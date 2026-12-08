namespace standalone;

import yaml.nodes;

fn yaml_has_key(doc: YamlDocument&, first: i64, key: i64) -> bool {
    var at = first;
    while at >= 0 {
        if !yaml_step(doc, key) {
            return false;
        }
        if yaml_text(doc, doc.edges[at].key) == yaml_text(doc, key) {
            return true;
        }
        at = doc.edges[at].next;
    }
    return false;
}

fn yaml_merge_map(doc: YamlDocument&, id: i64, original: i64, source: i64) -> bool {
    if doc.nodes[source].kind != YamlKind.Mapping {
        yaml_issue(doc, source, "YAML merge requires a mapping");
        return false;
    }
    var at = doc.nodes[source].first;
    while at >= 0 {
        let edge = doc.edges[at];
        if !yaml_step(doc, id) {
            return false;
        }
        if !yaml_has_key(doc, original, edge.key) && !yaml_has_key(doc, doc.nodes[id].first, edge.key) {
            if doc.error.len > 0 {
                return false;
            }
            yaml_link(doc, id, edge.key, edge.value);
        }
        if doc.error.len > 0 {
            return false;
        }
        at = edge.next;
    }
    return true;
}

fn yaml_merge(doc: YamlDocument&, id: i64, original: i64, value: i64) -> bool {
    if doc.nodes[value].kind != YamlKind.Sequence {
        return yaml_merge_map(doc, id, original, value);
    }
    var at = doc.nodes[value].first;
    while at >= 0 {
        let edge = doc.edges[at];
        if !yaml_merge_map(doc, id, original, edge.value) {
            return false;
        }
        at = edge.next;
    }
    return true;
}

recursive fn yaml_resolve_node(doc: YamlDocument&, id: i64, depth: i64) -> i64 {
    if !yaml_step(doc, id) {
        return -1;
    }
    if doc.nodes[id].state == 2 {
        return doc.nodes[id].target;
    }
    if doc.nodes[id].state == 1 {
        return yaml_issue(doc, id, "cyclic YAML reference");
    }
    if depth > 64 {
        return yaml_issue(doc, id, "YAML resolution depth exceeded");
    }
    doc.nodes[id].state = 1;
    let node = doc.nodes[id];
    var target = id;
    if node.target >= 0 {
        target = yaml_resolve_node(doc, node.target, depth + 1);
        if target < 0 {
            return -1;
        }
    } else {
        doc.nodes[id].first = -1;
        doc.nodes[id].last = -1;
        var at = node.first;
        var merged = false;
        while at >= 0 {
            let edge = doc.edges[at];
            let value = yaml_resolve_node(doc, edge.value, depth + 1);
            if value < 0 {
                return -1;
            }
            if edge.key >= 0 && yaml_text(doc, edge.key) == "<<" {
                if merged {
                    return yaml_issue(doc, edge.key, "duplicate YAML merge key");
                }
                if !yaml_merge(doc, id, node.first, value) {
                    return -1;
                }
                merged = true;
            } else {
                if edge.key >= 0 && yaml_has_key(doc, doc.nodes[id].first, edge.key) {
                    return yaml_issue(doc, edge.key, "duplicate explicit YAML mapping key");
                }
                if doc.error.len > 0 {
                    return -1;
                }
                yaml_link(doc, id, edge.key, value);
            }
            at = edge.next;
        }
    }
    doc.nodes[id].state = 2;
    doc.nodes[id].target = target;
    return target;
}
