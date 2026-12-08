namespace standalone;

import yaml.include_depth;
import yaml.nodes;
import yaml.paths;
import yaml.resolve;
import yaml.sources;

fn read_yaml(doc: YamlDocument&, path: const u8[:], input: const u8[:]) -> bool {
    if path.len == 0 || path.len > 4096 {
        yaml_problem(doc, -1, 0, 1, 1, "invalid YAML document path");
        return false;
    }
    for b in path {
        if b == 0 {
            yaml_problem(doc, -1, 0, 1, 1, "invalid YAML document path");
            return false;
        }
    }
    var canonical: u8[..4096] = [];
    if !yaml_canonical_path(path, canonical) {
        canonical.append(path);
    }
    let root = yaml_add_source(doc, path, canonical, input, -1, 0);
    if root < 0 || doc.error.len > 0 || !yaml_targets(doc) || yaml_include_height(doc, 0, 0) < 0 {
        return false;
    }
    let resolved = yaml_resolve_node(doc, root, 0);
    if doc.error.len > 0 || resolved < 0 {
        return false;
    }
    doc.root = resolved;
    return true;
}
