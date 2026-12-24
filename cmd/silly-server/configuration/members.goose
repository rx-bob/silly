namespace standalone;

import config;
import yaml.reader;

fn is_mapping(doc: YamlDocument&, id: i64) -> bool {
    return id >= 0 && doc.nodes[id].kind == YamlKind.Mapping;
}

fn is_scalar(doc: YamlDocument&, id: i64) -> bool {
    return id >= 0 && doc.nodes[id].kind == YamlKind.Scalar;
}

fn is_sequence(doc: YamlDocument&, id: i64) -> bool {
    return id >= 0 && doc.nodes[id].kind == YamlKind.Sequence;
}

fn is_string(doc: YamlDocument&, id: i64) -> bool {
    return is_scalar(doc, id) && (!doc.sources[doc.nodes[id].source].json_flow || doc.nodes[id].quoted);
}

fn member(doc: YamlDocument&, id: i64, name: const u8[:]) -> i64 {
    if !is_mapping(doc, id) {
        return -1;
    }
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        if yaml_text(doc, doc.edges[edge].key) == name {
            return doc.edges[edge].value;
        }
        edge = doc.edges[edge].next;
    }
    return -1;
}

fn allowed_members(doc: YamlDocument&, id: i64, names: const(const u8[:])[:]) -> bool {
    if !is_mapping(doc, id) {
        return false;
    }
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        var known = false;
        for name in names {
            if yaml_text(doc, doc.edges[edge].key) == name {
                known = true;
            }
        }
        if !known {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn compile_error(result: ConfigResult&, doc: YamlDocument&, id: i64, message: const u8[:]) -> bool {
    result.error = message;
    if id >= 0 {
        result.offset = doc.nodes[id].offset;
        result.line = doc.nodes[id].line;
        result.column = doc.nodes[id].column;
        result.source.append(yaml_source(doc, id));
        let parent = doc.sources[doc.nodes[id].source].parent;
        if parent >= 0 {
            result.parent_source.append(yaml_source(doc, parent));
            result.parent_line = doc.nodes[parent].line;
        }
    }
    return false;
}

fn config_mark(doc: YamlDocument&, id: i64) -> ConfigMark {
    if id < 0 {
        return ConfigMark {
        };
    }
    let node = doc.nodes[id];
    return ConfigMark {
        source: node.source,
        line: node.line,
        column: node.column,
        offset: node.offset
    };
}

fn retain_sources(doc: YamlDocument&, config: Config&) {
    for index in doc.sources.len {
        let source = doc.sources[index];
        var retained = ConfigSource {
        };
        retained.path.append(yaml_filename(doc, index));
        if source.parent >= 0 {
            retained.parent_path.append(yaml_source(doc, source.parent));
            retained.parent_line = doc.nodes[source.parent].line;
        }
        config.sources.push(retained);
    }
}

fn read_on_off_flag(doc: YamlDocument&, id: i64, name: const u8[:], error_msg: const u8[:],
    result: ConfigResult&, value_out: bool&) -> bool {
        let node = member(doc, id, name);
        if node < 0 {
            return true;
        }
        if !is_scalar(doc, node) {
            return compile_error(result, doc, node, error_msg);
        }
        let value = yaml_text(doc, node);
        if silly::header_name_equal(value, "ON") {
            value_out = true;
            return true;
        }
        if silly::header_name_equal(value, "OFF") {
            value_out = false;
            return true;
        }
        return compile_error(result, doc, node, error_msg);
    }

fn read_send_compressed_directives(doc: YamlDocument&, id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            let item = doc.edges[edge];
            let k = yaml_text(doc, item.key);
            if k == "file.send-compressed" || k == "file.send-gzip" {
                let is_gzip = k == "file.send-gzip";
                let err_msg = if is_gzip {
                    "file.send-gzip requires ON, OFF or gunzip"
                } else {
                    "file.send-compressed requires ON, OFF or gunzip"
                };
                if !is_scalar(doc, item.value) {
                    return compile_error(result, doc, item.value, err_msg);
                }
                let value = yaml_text(doc, item.value);
                if silly::header_name_equal(value, "ON") {
                    settings.send_compressed = true;
                    settings.send_compressed_policy = silly::SidecarPolicy.On;
                } else if silly::header_name_equal(value, "OFF") {
                    settings.send_compressed = false;
                    settings.send_compressed_policy = silly::SidecarPolicy.Off;
                } else if silly::header_name_equal(value, "gunzip") {
                    settings.send_compressed = true;
                    settings.send_compressed_policy = silly::SidecarPolicy.Gunzip;
                } else {
                    return compile_error(result, doc, item.value, err_msg);
                }
            }
            edge = item.next;
        }
        return true;
    }
