namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn parse_index_directive(
    doc: YamlDocument&,
    node: i64,
    list: silly::IndexList&,
    result: ConfigResult&,
) -> bool {
    if doc.nodes[node].kind != YamlKind.Sequence {
        return compile_error(result, doc, node, "file.index requires a YAML sequence");
    }
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let item = doc.edges[edge].value;
        if !is_string(doc, item) {
            return compile_error(result, doc, item, "file.index entries must be strings");
        }
        let err = silly::index_list_add(list, yaml_text(doc, item));
        if err == silly::IndexError.InvalidName {
            return compile_error(result, doc, item, "invalid file.index filename");
        }
        if err == silly::IndexError.EntryLimit {
            return compile_error(result, doc, item, "file.index entry limit exceeded");
        }
        edge = doc.edges[edge].next;
    }
    return true;
}
