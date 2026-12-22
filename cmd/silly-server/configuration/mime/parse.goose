namespace standalone;

import silly from "../../../..";

import config;
import configuration.types;
import yaml.reader;

fn parse_mime_bool_attr(doc: YamlDocument&, node: i64, out: bool&, result: ConfigResult&) -> bool {
    if !is_scalar(doc, node) {
        return compile_error(result, doc, node, "is_compressible requires ON, OFF, YES, or NO");
    }
    let txt = yaml_text(doc, node);
    if silly::mime_eq_ignore_case(txt, "ON") || silly::mime_eq_ignore_case(txt, "YES") {
        out = true;
        return true;
    }
    if silly::mime_eq_ignore_case(txt, "OFF") || silly::mime_eq_ignore_case(txt, "NO") {
        out = false;
        return true;
    }
    return compile_error(result, doc, node, "is_compressible requires ON, OFF, YES, or NO");
}

fn parse_mime_priority_attr(doc: YamlDocument&, node: i64, out: silly::MimePriority&, result: ConfigResult&) -> bool {
    if !is_scalar(doc, node) {
        return compile_error(result, doc, node, "priority requires normal or highest");
    }
    let txt = yaml_text(doc, node);
    if silly::mime_eq_ignore_case(txt, "normal") {
        out = silly::MimePriority.Normal;
        return true;
    }
    if silly::mime_eq_ignore_case(txt, "highest") {
        out = silly::MimePriority.Highest;
        return true;
    }
    return compile_error(result, doc, node, "priority requires normal or highest");
}

fn seen_mime_extension(seen: const u8[..64][:], ext: const u8[:]) -> bool {
    for i in seen.len {
        if silly::mime_bytes_eq(seen[i][..], ext) {
            return true;
        }
    }
    return false;
}

struct MimeEntryTarget {
    media_type: const u8[:],
    attrs: silly::MimeAttributes,
    map: silly::MimeMap&,
    seen: u8[..64][>..]&,
}

fn add_mime_extension_node(
    doc: YamlDocument&,
    node: i64,
    target: MimeEntryTarget&,
    result: ConfigResult&,
) -> bool {
    if !is_scalar(doc, node) {
        return compile_error(result, doc, node, "mime extension must be a scalar");
    }
    let raw = yaml_text(doc, node);
    var norm: u8[..64] = [];
    if !silly::mime_normalize_extension(raw, norm) {
        return compile_error(result, doc, node, "invalid mime extension");
    }
    if seen_mime_extension(target.seen[..], norm[..]) {
        return compile_error(result, doc, node, "duplicate extension in mime directive");
    }
    target.seen.push(norm);
    let err = silly::mime_map_add_with_attributes(target.map, norm[..], target.media_type, target.attrs);
    if err != silly::MimeError.None {
        return compile_error(result, doc, node, "mime map entry limit exceeded");
    }
    return true;
}

fn parse_mime_extensions_value(
    doc: YamlDocument&,
    node: i64,
    target: MimeEntryTarget&,
    result: ConfigResult&,
) -> bool {
    if is_scalar(doc, node) {
        return add_mime_extension_node(doc, node, target, result);
    }
    if doc.nodes[node].kind == YamlKind.Sequence {
        var edge = doc.nodes[node].first;
        if edge < 0 {
            return compile_error(result, doc, node, "mime extensions sequence must not be empty");
        }
        while edge >= 0 {
            if !add_mime_extension_node(doc, doc.edges[edge].value, target, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }
    return compile_error(result, doc, node, "mime extensions must be a scalar or non-empty sequence");
}

fn parse_mime_type_entry(
    doc: YamlDocument&,
    key_node: i64,
    val_node: i64,
    map: silly::MimeMap&,
    seen: u8[..64][>..]&,
    result: ConfigResult&,
) -> bool {
    if !is_scalar(doc, key_node) {
        return compile_error(result, doc, key_node, "mime type key must be a scalar");
    }
    let media_type = yaml_text(doc, key_node);
    if media_type.len > 256 || !silly::mime_valid_media_type(media_type) {
        return compile_error(result, doc, key_node, "invalid mime media type");
    }
    var attrs = silly::default_mime_attributes(media_type);
    if is_scalar(doc, val_node) || doc.nodes[val_node].kind == YamlKind.Sequence {
        var target = MimeEntryTarget {
            media_type: media_type,
            attrs: attrs,
            map: map,
            seen: seen,
        };
        return parse_mime_extensions_value(doc, val_node, target, result);
    }
    if !is_mapping(doc, val_node) {
        return compile_error(result, doc, val_node, "mime type value must be an extension, sequence, or mapping");
    }
    var ext_node: i64 = -1;
    var edge = doc.nodes[val_node].first;
    while edge >= 0 {
        let k_node = doc.edges[edge].key;
        let v_node = doc.edges[edge].value;
        let k = yaml_text(doc, k_node);
        if k == "extensions" {
            ext_node = v_node;
        } else if k == "is_compressible" {
            if !parse_mime_bool_attr(doc, v_node, attrs.is_compressible, result) {
                return false;
            }
        } else if k == "priority" {
            if !parse_mime_priority_attr(doc, v_node, attrs.priority, result) {
                return false;
            }
        } else {
            return compile_error(result, doc, k_node, "unknown mime type attribute");
        }
        edge = doc.edges[edge].next;
    }
    if ext_node < 0 {
        return compile_error(result, doc, val_node, "mime type mapping requires extensions");
    }
    var target = MimeEntryTarget {
        media_type: media_type,
        attrs: attrs,
        map: map,
        seen: seen,
    };
    return parse_mime_extensions_value(doc, ext_node, target, result);
}

fn parse_mime_types_mapping(doc: YamlDocument&, node: i64, map: silly::MimeMap&, result: ConfigResult&) -> bool {
    if !is_mapping(doc, node) {
        return compile_error(result, doc, node, "mime types directive requires a mapping");
    }
    var seen: u8[..64][>..] = [];
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let item = doc.edges[edge];
        if !parse_mime_type_entry(doc, item.key, item.value, map, seen, result) {
            return false;
        }
        edge = item.next;
    }
    return true;
}

fn parse_mime_removetypes(doc: YamlDocument&, node: i64, map: silly::MimeMap&, result: ConfigResult&) -> bool {
    if doc.nodes[node].kind != YamlKind.Sequence || doc.nodes[node].first < 0 {
        return compile_error(result, doc, node, "file.mime.removetypes requires a non-empty sequence");
    }
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let item = doc.edges[edge].value;
        if !is_scalar(doc, item) {
            return compile_error(result, doc, item, "file.mime.removetypes entry must be a scalar");
        }
        let err = silly::mime_map_remove(map, yaml_text(doc, item));
        if err != silly::MimeError.None {
            return compile_error(result, doc, item, "invalid extension in file.mime.removetypes");
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn parse_mime_setdefaulttype(doc: YamlDocument&, node: i64, map: silly::MimeMap&, result: ConfigResult&) -> bool {
    if !is_scalar(doc, node) {
        return compile_error(result, doc, node, "file.mime.setdefaulttype requires a scalar");
    }
    let media_type = yaml_text(doc, node);
    if media_type.len > 256 || !silly::mime_valid_media_type(media_type) {
        return compile_error(result, doc, node, "invalid mime media type in file.mime.setdefaulttype");
    }
    let err = silly::mime_map_set_default_type(map, media_type);
    if err != silly::MimeError.None {
        return compile_error(result, doc, node, "invalid mime media type in file.mime.setdefaulttype");
    }
    return true;
}
