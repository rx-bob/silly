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

struct Http3BoundedSpec {
    name: const u8[:],
    min_val: i64,
    max_val: i64,
    msg: const u8[:],
}

fn read_http3_bounded(doc: YamlDocument&, spec: Http3BoundedSpec, out: i64&, mark: ConfigMark&,
    result: ConfigResult&) -> bool {
        let node = member(doc, doc.root, spec.name);
        if node < 0 {
            return true;
        }
        mark = config_mark(doc, node);
        let value = read_bounded_decimal(doc, node, spec.max_val);
        if value < spec.min_val {
            return compile_error(result, doc, node, spec.msg);
        }
        out = value;
        return true;
    }

fn read_http3_settings(doc: YamlDocument&, http3: Http3Settings&, result: ConfigResult&) -> bool {
    if !read_http3_flag(doc, "http3-alt-svc", http3.alt_svc, http3.alt_svc_explicit, http3.alt_svc_mark, result) {
        return false;
    }
    let max_field_spec = Http3BoundedSpec {
        name: "http3-max-field-section-size",
        min_val: 1,
        max_val: 16777216,
        msg: "http3-max-field-section-size requires an integer from 1 through 16777216",
    };
    if !read_http3_bounded(doc, max_field_spec, http3.max_field_section_size,
        http3.max_field_section_size_mark, result) {
            return false;
        }
    let max_streams_spec = Http3BoundedSpec {
        name: "http3-max-streams",
        min_val: 1,
        max_val: 100000,
        msg: "http3-max-streams requires an integer from 1 through 100000",
    };
    if !read_http3_bounded(doc, max_streams_spec, http3.max_streams, http3.max_streams_mark, result) {
        return false;
    }
    let idle_spec = Http3BoundedSpec {
        name: "http3-idle-timeout",
        min_val: 1,
        max_val: 3600000,
        msg: "http3-idle-timeout requires an integer from 1 through 3600000",
    };
    if !read_http3_bounded(doc, idle_spec, http3.idle_timeout_ms, http3.idle_timeout_mark, result) {
        return false;
    }
    let shutdown_spec = Http3BoundedSpec {
        name: "http3-graceful-shutdown-timeout",
        min_val: 0,
        max_val: 300000,
        msg: "http3-graceful-shutdown-timeout requires an integer from 0 through 300000",
    };
    return read_http3_bounded(doc, shutdown_spec, http3.graceful_shutdown_timeout_ms,
        http3.graceful_shutdown_timeout_mark, result);
}
