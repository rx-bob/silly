namespace access_render_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn bytes_eq(left: const u8[:], right: const u8[:]) -> bool {
    if left.len != right.len {
        return false;
    }
    for i in left.len {
        if left[i] != right[i] {
            return false;
        }
    }
    return true;
}

fn copy_into(dst: u8[:], src: const u8[:]) -> i64 {
    for i in src.len {
        dst[i] = src[i];
    }
    return src.len;
}

fn add_resp_header(hdrs: silly::AccessRespHeaders&, name: const u8[:], val: const u8[:]) {
    let idx = hdrs.count;
    let n_start = hdrs.used_bytes;
    let n_len = copy_into(hdrs.storage[n_start..], name);
    let v_start = n_start + n_len;
    let v_len = copy_into(hdrs.storage[v_start..], val);
    hdrs.entries[idx] = silly::AccessRespHeaderEntry {
        name_start: n_start,
        name_bytes: n_len,
        val_start: v_start,
        val_bytes: v_len,
    };
    hdrs.used_bytes = v_start + v_len;
    hdrs.count = idx + 1;
}

fn add_env_var(env: silly::AccessEnvVars&, name: const u8[:], val: const u8[:]) {
    let idx = env.count;
    let n_start = env.used_bytes;
    let n_len = copy_into(env.storage[n_start..], name);
    let v_start = n_start + n_len;
    let v_len = copy_into(env.storage[v_start..], val);
    env.entries[idx] = silly::AccessEnvEntry {
        name_start: n_start,
        name_bytes: n_len,
        val_start: v_start,
        val_bytes: v_len,
    };
    env.used_bytes = v_start + v_len;
    env.count = idx + 1;
}

fn render(fmt: const u8[:], escape: silly::AccessLogEscape, data: silly::AccessLogData) -> u8[>..] {
    let compiled = silly::access_log_compile(fmt, escape);
    assert(compiled.valid);
    var out: u8[>..] = [];
    let res = silly::render_access_log(out, fmt, compiled, data);
    assert(res == silly::AccessLogRenderResult.Ok);
    return out;
}

fn test_h1_core_and_empty_query() {
    var t = silly::AccessTelemetry {
    };
    t.local_addr_bytes = copy_into(t.local_addr, "127.0.0.1");
    t.local_port = 8080;
    t.remote_port = 54321;
    t.protocol_bytes = copy_into(t.protocol, "HTTP/1.1");
    t.host_name_bytes = copy_into(t.host_name, "example.com");
    t.url_path_bytes = copy_into(t.url_path, "/items");
    t.query_bytes = 0;
    t.remote_user_bytes = copy_into(t.remote_user, "alice");
    t.connection_id = 7;
    t.request_id = 42;
    t.http1_request_index = 3;
    t.orig_status = 200;
    t.request_header_bytes = 120;
    t.request_header_count = 4;
    t.request_header_text_bytes = 96;
    t.request_body_bytes = 0;
    t.response_header_bytes = 80;
    t.response_header_count = 2;
    t.response_header_text_bytes = 64;
    t.timing.accepted_us = 1000;
    t.timing.request_us = 1500;
    t.timing.head_us = 2000;
    t.timing.body_us = 2500;
    t.timing.final_us = 3500;
    t.timing.terminal_us = 4000;
    add_resp_header(t.orig_resp_headers, "X-Rewrite", "before");
    add_resp_header(t.final_resp_headers, "X-Rewrite", "after");
    add_env_var(t.env, "USER_ID", "u-99");

    let data = silly::AccessLogData {
        peer: "10.0.0.1",
        status: 201,
        payload_bytes: 512,
        telemetry: t,
    };

    var apache_fmt: u8[>..] = [];
    apache_fmt.append("%A %p %{remote}p %H %v %U [%q] %u %<s %s ");
    apache_fmt.append("%{connection-id}x %{request-id}x %{http1.request-index}x ");
    apache_fmt.append("%<{X-Rewrite}o %{X-Rewrite}o %{USER_ID}e %{total-time}x");
    let apache_out = render(apache_fmt, silly::AccessLogEscape.Apache, data);
    assert(bytes_eq(
        apache_out,
        "127.0.0.1 8080 54321 HTTP/1.1 example.com /items [] alice 200 201 7 42 3 before after u-99 0.002500\n",
        ));

    let json_fmt = "{\"q\":\"%q\",\"idx\":%{http1.request-index}x,\"orig\":\"%<{X-Rewrite}o\",\"final\":\"%{X-Rewrite}o\",\"env\":\"%{USER_ID}e\"}";
    let json_out = render(json_fmt, silly::AccessLogEscape.JSON, data);
    assert(bytes_eq(json_out, "{\"q\":\"\",\"idx\":3,\"orig\":\"before\",\"final\":\"after\",\"env\":\"u-99\"}\n"));
}

fn test_tls_h2_h3_proxy_and_exclusivity() {
    var t = silly::AccessTelemetry {
    };
    t.protocol_bytes = copy_into(t.protocol, "HTTP/2");
    t.http1_request_index = 1; // must NOT render because proto != HTTP/1.x
    t.tls.active = true;
    t.tls.backend_bytes = copy_into(t.tls.backend, "openssl");
    t.tls.protocol_version_bytes = copy_into(t.tls.protocol_version, "TLSv1.3");
    t.tls.cipher_bytes = copy_into(t.tls.cipher, "TLS_AES_128_GCM_SHA256");
    t.tls.cipher_bits = 128;
    t.tls.session_reused = 1;
    t.tls.server_name_bytes = copy_into(t.tls.server_name, "api.example.com");
    t.tls.negotiated_protocol_bytes = copy_into(t.tls.negotiated_protocol, "h2");

    t.h2.active = true;
    t.h2.stream_id = 5;
    t.h2.priority_received_set = true;
    t.h2.priority_received_exclusive = true;
    t.h2.priority_received_parent = 0;
    t.h2.priority_received_weight = 32;
    t.h2.extensible_priorities_bytes = copy_into(t.h2.extensible_priorities, "u=1, i");

    t.proxy.active = true;
    t.proxy.connect_time_us = 1000;
    t.proxy.total_time_us = 5000;
    t.proxy.req_header_bytes = 100;
    t.proxy.req_body_bytes = 50;
    t.proxy.tls.active = true;
    t.proxy.tls.protocol_version_bytes = copy_into(t.proxy.tls.protocol_version, "TLSv1.3");

    let data = silly::AccessLogData {
        status: 200,
        payload_bytes: 10,
        telemetry: t,
    };

    var fmt: u8[>..] = [];
    fmt.append("%{http1.request-index}x %{http2.stream-id}x %{http2.priority.received}x ");
    fmt.append("%{extensible-priorities}x %{http3.stream-id}x %{ssl.protocol-version}x ");
    fmt.append("%{ssl.cipher-bits}x %{proxy.request-bytes}x %{proxy.ssl.protocol-version}x");
    let apache_out = render(fmt, silly::AccessLogEscape.Apache, data);
    assert(bytes_eq(apache_out, "- 5 1:0:32 u=1, i - TLSv1.3 128 150 TLSv1.3\n"));

    var json_fmt: u8[>..] = [];
    json_fmt.append("{\"h1\":%{http1.request-index}x,\"h2\":%{http2.stream-id}x,");
    json_fmt.append("\"h3\":%{http3.stream-id}x,\"bits\":%{ssl.cipher-bits}x}");
    let json_out = render(json_fmt, silly::AccessLogEscape.JSON, data);
    assert(bytes_eq(json_out, "{\"h1\":null,\"h2\":5,\"h3\":null,\"bits\":128}\n"));
}

fn test_overflow_returns_minus_one() {
    let compiled = silly::access_log_compile("%m", silly::AccessLogEscape.Apache);
    assert(compiled.valid);
    var small: u8[1] = [0; 1];
    let data = silly::AccessLogData {
        method: "GET"
    };
    assert(silly::render_access_log_into(small, "%m", compiled, data) == -1);
}

fn::main() {
    access_render_test::test_h1_core_and_empty_query();
    access_render_test::test_tls_h2_h3_proxy_and_exclusivity();
    access_render_test::test_overflow_returns_minus_one();
}
