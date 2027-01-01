namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

fn clear_dos_detector_config(config: Config&) {
    config.dos_detector_configs.clear();
    config.dos_detector_headers.clear();
    config.dos_detector_bytes.clear();
    config.global_dos_detector_id = -1;
}

fn append_dos_bytes(
    config: Config&,
    data: const u8[:],
    start_out: i64&,
    len_out: i64&,
) -> bool {
    let n = data.len;
    if n == 0 {
        start_out = 0;
        len_out = 0;
        return true;
    }
    if config.dos_detector_bytes.len + n > CONFIG_DOS_BYTES_MAX {
        return false;
    }
    start_out = config.dos_detector_bytes.len;
    len_out = n;
    config.dos_detector_bytes.append(data);
    return true;
}

fn push_dos_detector_rule(
    config: Config&,
    doc: YamlDocument&,
    node_id: i64,
    rule: DosDetectorRuleConfig,
    result: ConfigResult&,
    out_id: i64&,
) -> bool {
    if config.dos_detector_configs.len >= CONFIG_DOS_RULES_MAX {
        return compile_error(result, doc, node_id, "dos-detector rule budget exceeded");
    }
    out_id = config.dos_detector_configs.len;
    config.dos_detector_configs.push(rule);
    return true;
}

fn dos_parse_i64(text: const u8[:], out: i64&) -> bool {
    if text.len == 0 {
        return false;
    }
    var acc: i64 = 0;
    for i in text.len {
        let ch = text[i];
        if ch < '0' || ch > '9' {
            return false;
        }
        let digit = (ch - '0') as i64;
        if acc > (9223372036854775807 - digit) / 10 {
            return false;
        }
        acc = acc * 10 + digit;
    }
    out = acc;
    return true;
}

fn dos_parse_bool(doc: YamlDocument&, node_id: i64, out: bool&) -> bool {
    if !is_scalar(doc, node_id) {
        return false;
    }
    let t = yaml_text(doc, node_id);
    if t == "ON" || t == "on" || t == "true" || t == "TRUE" {
        out = true;
        return true;
    }
    if t == "OFF" || t == "off" || t == "false" || t == "FALSE" {
        out = false;
        return true;
    }
    return false;
}

fn dos_lower_eq(a: const u8[:], b_lower: const u8[:]) -> bool {
    if a.len != b_lower.len {
        return false;
    }
    for i in a.len {
        var ch = a[i];
        if ch >= 'A' && ch <= 'Z' {
            ch = ch + 32;
        }
        if ch != b_lower[i] {
            return false;
        }
    }
    return true;
}

fn dos_is_framing_header(name: const u8[:]) -> bool {
    return dos_lower_eq(name, "content-length") || dos_lower_eq(name, "transfer-encoding");
}

fn dos_valid_header_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 64 {
        return false;
    }
    for i in name.len {
        let ch = name[i];
        if ch <= ' ' || ch >= 127 || ch == ':' {
            return false;
        }
    }
    return !dos_is_framing_header(name);
}

fn compile_dos_headers(
    config: Config&,
    doc: YamlDocument&,
    headers_id: i64,
    rule: DosDetectorRuleConfig&,
    result: ConfigResult&,
) -> bool {
    if !is_mapping(doc, headers_id) {
        return compile_error(result, doc, headers_id, "dos-detector headers must be a mapping");
    }
    rule.header_start = config.dos_detector_headers.len;
    rule.header_count = 0;
    var edge = doc.nodes[headers_id].first;
    while edge >= 0 {
        let k = doc.edges[edge].key;
        let v = doc.edges[edge].value;
        let name = yaml_text(doc, k);
        if !dos_valid_header_name(name) {
            return compile_error(result, doc, k, "invalid or framing header name in dos-detector");
        }
        if !is_scalar(doc, v) {
            return compile_error(result, doc, v, "dos-detector header value must be a scalar");
        }
        let val = yaml_text(doc, v);
        if val.len > 256 {
            return compile_error(result, doc, v, "dos-detector header value exceeds 256 bytes");
        }
        if rule.header_count >= 8 {
            return compile_error(result, doc, k, "dos-detector supports at most 8 headers");
        }
        if config.dos_detector_headers.len >= CONFIG_DOS_HEADERS_MAX {
            return compile_error(result, doc, k, "dos-detector headers budget exceeded");
        }
        var h = DosHeaderConfig {
        };
        if !append_dos_bytes(config, name, h.name_start, h.name_len) {
            return compile_error(result, doc, k, "dos-detector bytes budget exceeded");
        }
        if !append_dos_bytes(config, val, h.value_start, h.value_len) {
            return compile_error(result, doc, v, "dos-detector bytes budget exceeded");
        }
        config.dos_detector_headers.push(h);
        rule.header_count = rule.header_count + 1;
        edge = doc.edges[edge].next;
    }
    return true;
}

struct DosParseFlags {
    has_period: bool = false,
    has_period_ms: bool = false,
    has_threshold: bool = false,
    has_ban: bool = false,
    has_ban_ms: bool = false,
    has_cache: bool = false,
}

fn compile_dos_detector_response_kv(
    config: Config&,
    doc: YamlDocument&,
    edge: i64,
    rule: DosDetectorRuleConfig&,
    result: ConfigResult&,
) -> bool {
    let k = doc.edges[edge].key;
    let v = doc.edges[edge].value;
    let key = yaml_text(doc, k);
    if key == "forwarded" {
        if !dos_parse_bool(doc, v, rule.forwarded) {
            return compile_error(result, doc, v, "dos-detector forwarded must be ON/OFF/true/false");
        }
    } else if key == "status" {
        var st: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), st) || st < 400 || st > 599 {
            return compile_error(result, doc, v, "dos-detector status must be 400..599");
        }
        rule.status_code = st as u16;
    } else if key == "retry-after" {
        if !dos_parse_bool(doc, v, rule.retry_after) {
            return compile_error(result, doc, v, "dos-detector retry-after must be ON/OFF/true/false");
        }
    } else if key == "headers" {
        if !compile_dos_headers(config, doc, v, rule, result) {
            return false;
        }
    } else if key == "body" {
        if !is_scalar(doc, v) {
            return compile_error(result, doc, v, "dos-detector body must be a scalar");
        }
        let body = yaml_text(doc, v);
        if body.len > 4096 {
            return compile_error(result, doc, v, "dos-detector body exceeds 4096 bytes");
        }
        if !append_dos_bytes(config, body, rule.body_start, rule.body_len) {
            return compile_error(result, doc, v, "dos-detector bytes budget exceeded");
        }
    } else {
        return compile_error(result, doc, k, "unknown key in dos-detector");
    }
    return true;
}

fn compile_dos_detector_kv(
    config: Config&,
    doc: YamlDocument&,
    edge: i64,
    rule: DosDetectorRuleConfig&,
    flags: DosParseFlags&,
    result: ConfigResult&,
) -> bool {
    let k = doc.edges[edge].key;
    let v = doc.edges[edge].value;
    let key = yaml_text(doc, k);
    if key == "period" {
        if flags.has_period_ms {
            return compile_error(result, doc, k, "cannot specify both period and period-ms");
        }
        var sec: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), sec) || sec < 1 || sec > 86400 {
            return compile_error(result, doc, v, "dos-detector period must be 1..86400");
        }
        rule.period_ms = sec * 1000;
        flags.has_period = true;
    } else if key == "period-ms" {
        if flags.has_period {
            return compile_error(result, doc, k, "cannot specify both period and period-ms");
        }
        var ms: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), ms) || ms < 1 || ms > 86400000 {
            return compile_error(result, doc, v, "dos-detector period-ms must be 1..86400000");
        }
        rule.period_ms = ms;
        flags.has_period_ms = true;
    } else if key == "threshold" {
        var th: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), th) || th < 1 || th > 1000000 {
            return compile_error(result, doc, v, "dos-detector threshold must be 1..1000000");
        }
        rule.threshold = th;
        flags.has_threshold = true;
    } else if key == "ban-period" {
        if flags.has_ban_ms {
            return compile_error(result, doc, k, "cannot specify both ban-period and ban-period-ms");
        }
        var sec: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), sec) || sec < 0 || sec > 604800 {
            return compile_error(result, doc, v, "dos-detector ban-period must be 0..604800");
        }
        rule.ban_period_ms = sec * 1000;
        flags.has_ban = true;
    } else if key == "ban-period-ms" {
        if flags.has_ban {
            return compile_error(result, doc, k, "cannot specify both ban-period and ban-period-ms");
        }
        var ms: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), ms) || ms < 0 || ms > 604800000 {
            return compile_error(result, doc, v, "dos-detector ban-period-ms must be 0..604800000");
        }
        rule.ban_period_ms = ms;
        flags.has_ban_ms = true;
    } else if key == "cache-size" {
        var cs: i64 = 0;
        if !is_scalar(doc, v) || !dos_parse_i64(yaml_text(doc, v), cs) || cs < 1 || cs > 16384 {
            return compile_error(result, doc, v, "dos-detector cache-size must be 1..16384");
        }
        rule.cache_size = cs;
        flags.has_cache = true;
    } else {
        return compile_dos_detector_response_kv(config, doc, edge, rule, result);
    }
    return true;
}

fn compile_dos_detector_mapping(
    config: Config&,
    doc: YamlDocument&,
    node_id: i64,
    result: ConfigResult&,
    out_id: i64&,
) -> bool {
    var rule = DosDetectorRuleConfig {
        mark: config_mark(doc, node_id),
    };
    var flags = DosParseFlags {
    };
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        if !compile_dos_detector_kv(config, doc, edge, rule, flags, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    if !flags.has_period && !flags.has_period_ms {
        return compile_error(result, doc, node_id, "dos-detector requires period or period-ms");
    }
    if !flags.has_threshold {
        return compile_error(result, doc, node_id, "dos-detector requires threshold");
    }
    if !flags.has_cache {
        return compile_error(result, doc, node_id, "dos-detector requires cache-size");
    }
    return push_dos_detector_rule(config, doc, node_id, rule, result, out_id);
}

fn compile_dos_detector_node(
    config: Config&,
    doc: YamlDocument&,
    node_id: i64,
    result: ConfigResult&,
    out_id: i64&,
) -> bool {
    if is_scalar(doc, node_id) {
        let scalar_text = yaml_text(doc, node_id);
        if is_string(doc, node_id) && (scalar_text == "OFF" || scalar_text == "off") {
            return push_dos_detector_rule(
                config,
                doc,
                node_id,
                DosDetectorRuleConfig {
                    off: true,
                    mark: config_mark(doc, node_id),
                },
                result,
                out_id,
            );
        }
        return compile_error(result, doc, node_id, "dos-detector scalar must be OFF");
    }
    if is_mapping(doc, node_id) {
        return compile_dos_detector_mapping(config, doc, node_id, result, out_id);
    }
    return compile_error(result, doc, node_id, "dos-detector must be OFF or a mapping");
}

fn read_global_dos_detector(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let id = member(doc, doc.root, "dos-detector");
    if id < 0 {
        return true;
    }
    return compile_dos_detector_node(config, doc, id, result, config.global_dos_detector_id);
}

fn read_host_dos_detector(
    doc: YamlDocument&,
    host_id: i64,
    config: Config&,
    host: HostConfig&,
    result: ConfigResult&,
) -> bool {
    let id = member(doc, host_id, "dos-detector");
    if id < 0 {
        return true;
    }
    return compile_dos_detector_node(config, doc, id, result, host.dos_detector_id);
}

fn read_path_dos_detector(
    doc: YamlDocument&,
    path_id: i64,
    config: Config&,
    path: PathConfig&,
    result: ConfigResult&,
) -> bool {
    let id = member(doc, path_id, "dos-detector");
    if id < 0 {
        return true;
    }
    return compile_dos_detector_node(config, doc, id, result, path.dos_detector_id);
}
