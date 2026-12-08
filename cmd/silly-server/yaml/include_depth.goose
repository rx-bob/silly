namespace standalone;

import yaml.nodes;

recursive fn yaml_include_height(doc: YamlDocument&, source: i64, depth: i64) -> i64 {
    let entry = doc.sources[source];
    if depth > 32 {
        return yaml_issue(doc, entry.root, "YAML included document depth exceeded");
    }
    if entry.visiting {
        return yaml_issue(doc, entry.root, "cyclic YAML reference");
    }
    if entry.height >= 0 {
        return entry.height;
    }
    doc.sources[source].visiting = true;
    var height: i64 = 0;
    for offset in entry.node_count {
        let id = entry.node_start + offset;
        let node = doc.nodes[id];
        if node.tag != YamlTag.Include {
            continue;
        }
        if !yaml_step(doc, id) {
            return -1;
        }
        let child = yaml_include_height(doc, doc.nodes[node.target].source, depth + 1);
        if child < 0 {
            return -1;
        }
        if child >= 32 {
            return yaml_issue(doc, id, "YAML included document depth exceeded");
        }
        if child + 1 > height {
            height = child + 1;
        }
    }
    doc.sources[source].visiting = false;
    doc.sources[source].height = height;
    return height;
}
