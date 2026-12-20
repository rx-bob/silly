namespace silly_check;

import os;
import std;

import .config;

fn append_sources(out: u8[>..]&, root: u8[:], directory: u8[:]) -> bool {
    var listing: u8[>..] = [];
    if !list_dir(str(root, "/", directory), listing) {
        return false;
    }
    var start: i64 = 0;
    for end in listing.len {
        if listing[end] != '\n' {
            continue;
        }
        if listing.len > 16 * 1024 * 1024 || out.len > 16 * 1024 * 1024 {
            return false;
        }
        let path = str(directory, "/", listing[start..end]);
        if ends_with(path, ".goose") {
            out.append(path);
            out.push('\n');
        }
        start = end + 1;
    }
    return true;
}

fn tree_sources(out: u8[>..]&, root: u8[:], directory: u8[:]) -> bool {
    var pending: u8[>..] = [];
    pending.append(directory);
    pending.push('\n');
    var cursor: i64 = 0;
    while cursor < pending.len {
        var end = cursor;
        while pending[end] != '\n' {
            end += 1;
        }
        let current = str(pending[cursor..end]);
        var depth: i64 = 0;
        for byte in current {
            if byte == '/' {
                depth += 1;
            }
        }
        if depth >= 64 {
            return false;
        }
        cursor = end + 1;
        var listing: u8[>..] = [];
        if !list_dir(str(root, "/", current), listing) {
            return false;
        }
        var start: i64 = 0;
        for offset in listing.len {
            if listing[offset] != '\n' {
                continue;
            }
            if pending.len > 16 * 1024 * 1024 || out.len > 16 * 1024 * 1024 || listing.len > 16 * 1024 * 1024 {
                return false;
            }
            let path = str(current, "/", listing[start..offset]);
            if is_dir(str(root, "/", path)) {
                pending.append(path);
                pending.push('\n');
            } else if ends_with(path, ".goose") {
                out.append(path);
                out.push('\n');
            }
            start = offset + 1;
        }
    }
    return true;
}

fn executable_source(config: Config&, path: u8[:]) -> bool {
    var source: u8[>..] = [];
    if !read_file(str(config.root, "/", path), source) {
        report(config, str("read-source-", path), false);
        return false;
    }
    return find(source, "fn::main(") >= 0;
}

fn external_fixture(path: u8[:]) -> bool {
    return ends_with(path, "/status_fixture.goose") || ends_with(path, "/access_log_fixture.goose")
        || ends_with(path, "/stream_access_fixture.goose")
        || ends_with(path, "/pending_access_fixture.goose")
        || ends_with(path, "/error_log_routing_fixture.goose")
        || ends_with(path, "/tls_pending_fixture.goose") || ends_with(path, "/tls_runtime_fixture.goose")
        || ends_with(path, "/general_web/tls/tls_reference.goose")
        || ends_with(path, "/general_web/virtual_hosts/virtual_hosts_fixture.goose")
        || ends_with(path, "/streaming/tls/pressure.goose") || ends_with(path, "/tls_close_fixture.goose")
        || ends_with(path, "/tls_buffered_fixture.goose") || ends_with(path, "/tls_sni_fixture.goose")
        || path == "tests/standalone/ocsp/provider_fixture.goose"
        || path == "tests/standalone/ocsp/cap_fixture.goose"
        || path == "tests/standalone/ocsp/provider_fixture.goose"
        || path == "tests/standalone/tickets/activity_fixture.goose"
        || path == "tests/standalone/tickets/file_preflight.goose"
        || ends_with(path, "/tls_client_order_fixture.goose")
        || path == "tests/quic/handshake_fixture.goose"
        || path == "tests/quic/flow_control_test.goose"
        || ends_with(path, "/client_transport_test.goose")
        || ends_with(path, "/client_http_test.goose")
        || path == "tests/client/proxy/backend_pool/wire.goose"
        || ends_with(path, "/proxy_test.goose") || ends_with(path, "/promptnook_proxy_test.goose");
}

fn ffi_fixture(path: u8[:]) -> bool {
    if ends_with(path, "/files_fixture.goose") || ends_with(path, "/file_fixture.goose")
        || ends_with(path, "/client_fixture.goose")
        || ends_with(path, "/static_portal_fixture.goose") {
            return true;
    }
    let exceptions = [
        "tests/support/goose_check/process.goose",
        "src/files/core/file_native.goose",
        "src/files/static/static_native.goose",
        "src/transport/transport.goose",
        "packages/tls/provider.goose",
        "packages/client/native.goose",
        "tests/integration/general_web/tls/tls_reference.goose",
        "tests/streaming/tls/pressure.goose",
        "tests/server/io/tls_dispatch_test.goose",
        "tests/runtime/core/tls_admission_test.goose",
        "tests/runtime/fixtures/tls/tls_runtime_fixture.goose",
        "tests/runtime/fixtures/tls/error_log/error_log_routing_fixture.goose",
        "tests/runtime/fixtures/tls/tls_pending_fixture.goose",
        "tests/server/connection/tls_close_state_test.goose",
        "tests/integration/promptnook/proxy/promptnook_proxy_fixture.goose",
        "tests/client/proxy/proxy_fixture.goose",
        "tests/files/static/static_metadata_fixture.goose",
    ];
    for exception in exceptions {
        if path == exception {
            return true;
        }
    }
    return false;
}
