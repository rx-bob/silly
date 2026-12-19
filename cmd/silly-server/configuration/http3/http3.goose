namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn read_http3_flag(doc: YamlDocument&, name: const u8[:], out: bool&, explicit: bool&,
    mark: ConfigMark&, result: ConfigResult&) -> bool {
        let node = member(doc, doc.root, name);
        if node < 0 {
            return true;
        }
        mark = config_mark(doc, node);
        if !is_string(doc, node) {
            return compile_error(result, doc, node, "http3-alt-svc requires ON or OFF");
        }
        let value = yaml_text(doc, node);
        if silly::header_name_equal(value, "ON") {
            out = true;
            explicit = true;
            return true;
        }
        if silly::header_name_equal(value, "OFF") {
            out = false;
            explicit = true;
            return true;
        }
        return compile_error(result, doc, node, "http3-alt-svc requires ON or OFF");
}

fn read_http3_bounded(doc: YamlDocument&, name: const u8[:], min_val: i64, max_val: i64,
    out: i64&, mark: ConfigMark&, msg: const u8[:], result: ConfigResult&) -> bool {
        let node = member(doc, doc.root, name);
        if node < 0 {
            return true;
        }
        mark = config_mark(doc, node);
        let value = read_bounded_decimal(doc, node, max_val);
        if value < min_val {
            return compile_error(result, doc, node, msg);
        }
        out = value;
        return true;
}

fn read_http3_settings(doc: YamlDocument&, http3: Http3Settings&, result: ConfigResult&) -> bool {
    if !read_http3_flag(doc, "http3-alt-svc", http3.alt_svc, http3.alt_svc_explicit, http3.alt_svc_mark, result) {
        return false;
    }
    if !read_http3_bounded(doc, "http3-max-field-section-size", 1, 16777216, http3.max_field_section_size,
        http3.max_field_section_size_mark,
        "http3-max-field-section-size requires an integer from 1 through 16777216", result) {
            return false;
    }
    if !read_http3_bounded(doc, "http3-max-streams", 1, 100000, http3.max_streams, http3.max_streams_mark,
        "http3-max-streams requires an integer from 1 through 100000", result) {
            return false;
    }
    if !read_http3_bounded(doc, "http3-idle-timeout", 1, 3600000, http3.idle_timeout_ms,
        http3.idle_timeout_mark,
        "http3-idle-timeout requires an integer from 1 through 3600000", result) {
            return false;
    }
    return read_http3_bounded(doc, "http3-graceful-shutdown-timeout", 0, 300000,
        http3.graceful_shutdown_timeout_ms, http3.graceful_shutdown_timeout_mark,
        "http3-graceful-shutdown-timeout requires an integer from 0 through 300000", result);
}
