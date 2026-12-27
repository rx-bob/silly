namespace standalone;

import silly from "../../..";

import std;

import config;
import configuration.members;
import configuration.types;
import directives;
import silly.src.files.static.static_extensions;
import yaml.reader;

fn normalize_extension(doc: YamlDocument&, id: i64, extension: silly::StaticExtension&) -> bool {
    if !is_scalar(doc, id) {
        return false;
    }
    let suffix = yaml_text(doc, id);
    if suffix == "default" {
        return true;
    }
    if suffix.len < 2 || suffix.len > extension.suffix.cap || suffix[0] != '.' {
        return false;
    }
    for i in suffix.len {
        var byte = suffix[i];
        if byte <= 32 || byte >= 127 || byte == '/' || (i > 0 && byte == '.') {
            return false;
        }
        if byte >= 'A' && byte <= 'Z' {
            byte += 'a' - 'A';
        }
        extension.suffix.push(byte);
    }
    return true;
}

fn add_extension(doc: YamlDocument&, id: i64, media: const u8[:], entries: silly::StaticExtension[>..]&) -> bool {
    var extension = silly::StaticExtension {
    };
    if !normalize_extension(doc, id, extension) {
        return false;
    }
    for existing in entries {
        if existing.suffix == extension.suffix {
            return false;
        }
    }
    if entries.len >= CONFIG_EXTENSION_SCOPE_MAX {
        return false;
    }
    extension.media.append(media);
    entries.push(extension);
    return true;
}

fn read_extension(doc: YamlDocument&, id: i64, entries: silly::StaticExtension[>..]&) -> bool {
    if !is_mapping(doc, id) {
        return false;
    }
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let item = doc.edges[edge];
        if !directive_allowed(yaml_text(doc, item.key), DirectiveScope.Extension, doc.nodes[item.value].kind) {
            return false;
        }
        edge = item.next;
    }
    let selector = member(doc, id, "extension");
    let handler = member(doc, id, "silly.file");
    if selector < 0 || !is_scalar(doc, handler) {
        return false;
    }
    let media = yaml_text(doc, handler);
    if media.len > 480 || !silly::valid_body_type(media) {
        return false;
    }
    if doc.nodes[selector].kind == YamlKind.Sequence {
        var edge = doc.nodes[selector].first;
        if edge < 0 {
            return false;
        }
        while edge >= 0 {
            if !add_extension(doc, doc.edges[edge].value, media, entries) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }
    return add_extension(doc, selector, media, entries);
}

fn read_extensions(doc: YamlDocument&, id: i64, settings: Settings&) -> bool {
    if id < 0 {
        return true;
    }
    var local: silly::StaticExtension[>..] = [];
    if !read_extension(doc, id, local) {
        return false;
    }
    for rule in local {
        var found = false;
        for i in settings.extensions.len {
            if settings.extensions[i].suffix == rule.suffix {
                settings.extensions[i] = rule;
                found = true;
                break;
            }
        }
        if !found {
            if settings.extensions.len >= CONFIG_EXTENSION_SCOPE_MAX {
                return false;
            }
            settings.extensions.push(rule);
        }
    }
    sort_extensions(settings.extensions);
    return true;
}

fn inherit_settings(parent: Settings&, out: Settings&) {
    out.has_listener = parent.has_listener;
    out.listing = parent.listing;
    out.keepalive_timeout_ms = parent.keepalive_timeout_ms;
    out.tunnel = parent.tunnel;
    out.tunnel_io_timeout_ms = parent.tunnel_io_timeout_ms;
    out.expect = parent.expect;
    out.forward_close_connection = parent.forward_close_connection;
    out.preserve_host = parent.preserve_host;
    out.proxy_protocol = parent.proxy_protocol;
    out.upstream_tls_verify = parent.upstream_tls_verify;
    out.upstream_tls_ca_index = parent.upstream_tls_ca_index;
    out.upstream_tls_cache_mode = parent.upstream_tls_cache_mode;
    out.upstream_tls_cache_capacity = parent.upstream_tls_cache_capacity;
    out.upstream_tls_cache_lifetime = parent.upstream_tls_cache_lifetime;
    out.upstream_tls_cache_scope = parent.upstream_tls_cache_scope;
    out.upstream_tls_cache_scope_id = parent.upstream_tls_cache_scope_id;
    out.http2_ratio = parent.http2_ratio;
    out.http2_force_cleartext = parent.http2_force_cleartext;
    out.http2_max_concurrent_streams = parent.http2_max_concurrent_streams;
    out.http3_ratio = parent.http3_ratio;
    out.http3_ecn = parent.http3_ecn;
    out.http3_max_concurrent_streams = parent.http3_max_concurrent_streams;
    out.extensions.clear();
    out.extensions.append(parent.extensions);
    out.ext_customized = parent.ext_customized;
    if parent.ext_customized {
        out.ext_map = silly::extension_handler_map_clone(parent.ext_map);
    }
    out.mime_customized = parent.mime_customized;
    if parent.mime_customized {
        out.mime_map = silly::mime_map_clone(parent.mime_map);
    }
    out.index_customized = parent.index_customized;
    if parent.index_customized {
        out.index_list = silly::index_list_clone(parent.index_list);
    }
    out.send_compressed = parent.send_compressed;
    out.send_compressed_policy = parent.send_compressed_policy;
    out.compression = parent.compression;
    out.expiry = parent.expiry;
}

fn sort_extensions(entries: silly::StaticExtension[>..]&) {
    for i in entries.len {
        var index = i;
        while index > 0 && silly::static_suffix_before(entries[index].suffix, entries[index - 1].suffix) {
            let current = entries[index];
            entries[index] = entries[index - 1];
            entries[index - 1] = current;
            index -= 1;
        }
    }
}

fn same_extension_table(a: const silly::StaticExtension[:], b: const silly::StaticExtension[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i].suffix != b[i].suffix || a[i].media != b[i].media {
            return false;
        }
    }
    return true;
}

fn retain_extensions(config: Config&, action: ActionConfig&, settings: Settings&) -> bool {
    if settings.extensions.len > CONFIG_MATERIALIZED_RULES_MAX - config.materialized_rules {
        return false;
    }
    config.materialized_rules += settings.extensions.len;
    action.extension_count = settings.extensions.len;
    action.extension_start = config.extensions.len;
    if config.actions.len > 0 {
        let previous = config.actions[config.actions.len - 1];
        let finish = previous.extension_start + previous.extension_count;
        let previous_rules = config.extensions[previous.extension_start..finish];
        if same_extension_table(previous_rules, settings.extensions) {
            action.extension_start = previous.extension_start;
            return true;
        }
    }
    if settings.extensions.len > CONFIG_EXTENSIONS_MAX - config.extensions.len {
        return false;
    }
    config.extensions.append(settings.extensions);
    return true;
}
