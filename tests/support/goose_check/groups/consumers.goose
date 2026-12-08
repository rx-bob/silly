namespace silly_check;

import os;
import std;

import build;
import config;

fn quoted_path(path: u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.push('"');
    for byte in path {
        if byte == '"' || byte == '\\' {
            out.push('\\');
        }
        if byte == '\n' {
            out.append("\\n");
        } else if byte == '\r' {
            out.append("\\r");
        } else if byte == '\t' {
            out.append("\\t");
        } else {
            out.push(byte);
        }
    }
    out.push('"');
    return out;
}

fn replace_import(source: u8[:], old: u8[:], path: u8[:]) -> u8[>..] {
    let at = find(source, old);
    assert(at >= 0);
    var result: u8[>..] = [];
    result.append(source[..at]);
    result.append(quoted_path(path));
    result.append(source[at + old.len..]);
    return result;
}

fn external_core(config: Config&, directory: u8[:], mode: u8[:]) {
    var original: u8[>..] = [];
    if !read_file(str(config.root, "/examples/reference/app.goose"), original) {
        report(config, "external-core-source", false);
        return;
    }
    let core = replace_import(original, "\"../..\"", config.root);
    let tls = replace_import(core, "\"../../packages/tls\"", str(config.root, "/packages/tls"));
    let source = replace_import(tls, "\"../../vendors/quill\"", str(config.root, "/vendors/quill"));
    let path = str(directory, "/core.goose");
    for module in["http2_scenarios.goose", "http2_run.goose"] {
        var scenarios: u8[>..] = [];
        if !read_file(str(config.root, "/examples/reference/", module), scenarios)
            || !write_file(str(directory, "/", module), scenarios) {
            report(config, "external-core-scenarios", false);
            return;
        }
    }
    if !write_file(path, source) {
        report(config, "external-core-write", false);
        return;
    }
    compile(config, path, mode);
}

fn external_portal(config: Config&, directory: u8[:], mode: u8[:]) {
    var original: u8[>..] = [];
    if !read_file(str(config.root, "/examples/reference/files_and_portal.goose"), original) {
        report(config, "external-portal-source", false);
        return;
    }
    let core = replace_import(original, "\"../..\"", config.root);
    let client = replace_import(core, "\"../../packages/client\"", str(config.root, "/packages/client"));
    let adapter = replace_import(client, "\"..\"",
        str(config.root, "/examples"));
    let source = replace_import(adapter, "\"../../vendors/quill\"", str(config.root, "/vendors/quill"));
    let path = str(directory, "/portal.goose");
    if !write_file(path, source) {
        report(config, "external-portal-write", false);
        return;
    }
    compile(config, path, mode);
}

fn external_import(config: Config&, directory: u8[:], mode: u8[:]) {
    var original: u8[>..] = [];
    if !read_file(str(config.root, "/tests/support/process_tests/consumer_import.goose"), original) {
        report(config, "external-import-source", false);
        return;
    }
    let core = replace_import(original, "\"../../..\"", config.root);
    let source = replace_import(core, "\"../../../vendors/quill\"", str(config.root, "/vendors/quill"));
    let path = str(directory, "/import.goose");
    if !write_file(path, source) {
        report(config, "external-import-write", false);
        return;
    }
    if compile(config, path, mode) {
        let label = str("run-external-import-", mode);
        let destination = binary(config, path, mode);
        command(config, str("external-logging-", mode),
            ["python3", "tests/support/process_tests/check_consumer_logging.py", argument(destination[..])]);
        if command(config, label, [argument(destination[..])]) {
            var output: u8[>..] = [];
            let read = check_process::read_log(logfile(config, label), output);
            report(config, str("external-import-record-", mode), read
                && find(output, "\"level\":\"info\"") >= 0
                && find(output, "\"msg\":\"external consumer record\"") >= 0);
        }
    }
}

fn external_consumers(config: Config&, mode: u8[:]) {
    if config.output == config.root || starts_with(config.output, str(config.root, "/")) {
        report(config, "external-consumer-output-must-be-outside-checkout", false);
        return;
    }
    let directory = str(config.output, "/consumers-", mode);
    if !make_dir(directory) {
        report(config, "external-consumer-directory", false);
        return;
    }
    external_core(config, directory, mode);
    external_import(config, directory, mode);
    external_portal(config, directory, mode);
}
