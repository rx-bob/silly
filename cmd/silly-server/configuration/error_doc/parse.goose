namespace standalone;

import silly from "../../../..";

import config;
import configuration.error_doc.types;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn clear_error_doc_config(config: Config&) {
    config.error_docs.clear();
    config.error_doc_bytes.clear();
    config.global_error_doc_start = 0;
    config.global_error_doc_count = 0;
}

fn end_global_error_doc_scope(config: Config&) {
    config.global_error_doc_count = config.error_docs.len - config.global_error_doc_start;
}

fn end_host_error_doc_scope(host: HostConfig&, config: Config&) {
    host.error_doc_count = config.error_docs.len - host.error_doc_start;
}

fn end_path_error_doc_scope(path: PathConfig&, config: Config&) {
    path.error_doc_count = config.error_docs.len - path.error_doc_start;
}

fn parse_error_doc_status_scalar(doc: YamlDocument&, node: i64) -> i32 {
    if !is_scalar(doc, node) || doc.nodes[node].quoted {
        return -1;
    }
    let text = yaml_text(doc, node);
    if text.len != 3 {
        return -1;
    }
    var value: i32 = 0;
    for byte in text {
        if byte < '0' || byte > '9' {
            return -1;
        }
        value = value * 10 + (byte - '0');
    }
    if !silly::valid_error_doc_status(value) {
        return -1;
    }
    return value;
}

struct ErrorDocParsedEntry {
    mark_node: i64,
    status: i32,
    url: const u8[:],
}

fn append_error_doc_rule(doc: YamlDocument&, entry: ErrorDocParsedEntry,
    seen: u64[:], config: Config&, result: ConfigResult&) -> bool {
        let offset = (entry.status - silly::ERROR_DOC_STATUS_MIN) as i64;
        let word = offset / 64;
        let bit = (1 as u64) << ((offset % 64) as u64);
        if (seen[word] & bit) != 0 {
            return compile_error(result, doc, entry.mark_node, "duplicate error-doc status in same scope");
        }
        seen[word] |= bit;
        if config.error_docs.len >= CONFIG_ERROR_DOCS_MAX {
            return compile_error(result, doc, entry.mark_node, "error-doc rule budget exceeded");
        }
        if config.error_doc_bytes.len > CONFIG_ERROR_DOC_BYTES_MAX
            || entry.url.len > CONFIG_ERROR_DOC_BYTES_MAX - config.error_doc_bytes.len {
                return compile_error(result, doc, entry.mark_node, "error-doc storage budget exceeded");
        }
        let url_start = config.error_doc_bytes.len;
        config.error_doc_bytes.append(entry.url);
        config.error_docs.push(ErrorDocRuleConfig {
            status: entry.status,
            url_start: url_start,
            url_bytes: entry.url.len,
            mark: config_mark(doc, entry.mark_node),
        });
        return true;
    }

fn read_error_doc_mapping(doc: YamlDocument&, node: i64, seen: u64[:], config: Config&,
    result: ConfigResult&) -> bool {
        if !is_mapping(doc, node) {
            return compile_error(result, doc, node, "error-doc entry must be a mapping");
        }
        var status_node: i64 = -1;
        var url_node: i64 = -1;
        var edge = doc.nodes[node].first;
        while edge >= 0 {
            let key = doc.edges[edge].key;
            let val = doc.edges[edge].value;
            if !is_string(doc, key) {
                return compile_error(result, doc, key, "error-doc mapping keys must be strings");
            }
            let name = yaml_text(doc, key);
            if name == "status" {
                status_node = val;
            } else if name == "url" {
                url_node = val;
            } else {
                return compile_error(result, doc, key, "unknown error-doc key");
            }
            edge = doc.edges[edge].next;
        }
        if status_node < 0 || url_node < 0 {
            return compile_error(result, doc, node, "error-doc requires both status and url");
        }
        if !is_string(doc, url_node) || !silly::valid_error_doc_url(yaml_text(doc, url_node)) {
            return compile_error(result, doc, url_node, "invalid error-doc url");
        }
        let url = yaml_text(doc, url_node);
        if is_scalar(doc, status_node) {
            let status = parse_error_doc_status_scalar(doc, status_node);
            if status < 0 {
                return compile_error(result, doc, status_node, "error-doc status must be an integer in 400..599");
            }
            return append_error_doc_rule(doc, ErrorDocParsedEntry {
                mark_node: status_node,
                status: status,
                url: url,
            }, seen, config, result);
        }
        if is_sequence(doc, status_node) {
            var count: i64 = 0;
            var sedge = doc.nodes[status_node].first;
            while sedge >= 0 {
                let item = doc.edges[sedge].value;
                let status = parse_error_doc_status_scalar(doc, item);
                if status < 0 {
                    return compile_error(result, doc, item, "error-doc status must be an integer in 400..599");
                }
                if !append_error_doc_rule(doc, ErrorDocParsedEntry {
                    mark_node: item,
                    status: status,
                    url: url,
                }, seen, config, result) {
                    return false;
                }
                count += 1;
                sedge = doc.edges[sedge].next;
            }
            if count == 0 {
                return compile_error(result, doc, status_node, "error-doc status sequence must not be empty");
            }
            return true;
        }
        return compile_error(result, doc, status_node, "error-doc status must be an integer or sequence");
    }

fn read_error_doc_rules(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    let node = member(doc, id, "error-doc");
    if node < 0 {
        return true;
    }
    var seen: u64[4] = [0; 4];
    if is_mapping(doc, node) {
        return read_error_doc_mapping(doc, node, seen, config, result);
    }
    if is_sequence(doc, node) {
        var count: i64 = 0;
        var edge = doc.nodes[node].first;
        while edge >= 0 {
            if !read_error_doc_mapping(doc, doc.edges[edge].value, seen, config, result) {
                return false;
            }
            count += 1;
            edge = doc.edges[edge].next;
        }
        if count == 0 {
            return compile_error(result, doc, node, "error-doc sequence must not be empty");
        }
        return true;
    }
    return compile_error(result, doc, node, "error-doc requires a mapping or sequence of mappings");
}
