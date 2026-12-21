namespace access_tokens_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn compile_ok(fmt: const u8[:], expected_mask: i64) {
    let compiled = silly::access_log_compile(fmt, silly::AccessLogEscape.Apache);
    assert(compiled.valid);
    assert(compiled.required_fields == expected_mask);
}

fn compile_err(fmt: const u8[:], expected_err: const u8[:]) {
    let compiled = silly::access_log_compile(fmt, silly::AccessLogEscape.Apache);
    assert(!compiled.valid);
    assert(compiled.error_token == expected_err);
}

fn test_narrow_format() {
    let brief = silly::access_log_compile("%m %s %b", silly::AccessLogEscape.Apache);
    assert(brief.valid);
    assert(brief.required_fields == (silly::ACCESS_FIELD_M | silly::ACCESS_FIELD_S | silly::ACCESS_FIELD_B));
    assert((brief.required_fields & silly::ACCESS_CAP_ANY_TELEMETRY) == 0);
}

fn test_core_and_time_tokens() {
    compile_ok("%h", silly::ACCESS_FIELD_H);
    compile_ok("%l", silly::ACCESS_FIELD_L);
    compile_ok("%u", silly::ACCESS_FIELD_U);
    compile_ok("%t", silly::ACCESS_FIELD_T);
    compile_ok("%r", silly::ACCESS_FIELD_R);
    compile_ok("%s", silly::ACCESS_FIELD_S);
    compile_ok("%b", silly::ACCESS_FIELD_B);
    compile_ok("%m", silly::ACCESS_FIELD_M);
    compile_ok("%V", silly::ACCESS_FIELD_V);
    compile_ok("%%", 0);
    compile_ok("%A", silly::ACCESS_CAP_LOCAL_ADDR);
    compile_ok("%H", silly::ACCESS_CAP_PROTOCOL);
    compile_ok("%U", silly::ACCESS_CAP_URI_PARTS);
    compile_ok("%v", silly::ACCESS_CAP_HOST_NAME);
    compile_ok("%p", silly::ACCESS_CAP_PORTS);
    compile_ok("%q", silly::ACCESS_CAP_URI_PARTS);
    compile_ok("%<s", silly::ACCESS_CAP_ORIG_RESP);
    compile_ok("%<{X-Orig-Header}o", silly::ACCESS_CAP_ORIG_RESP);
    compile_ok("%{local}p", silly::ACCESS_CAP_PORTS);
    compile_ok("%{remote}p", silly::ACCESS_CAP_PORTS);
    compile_ok("%{sec}t", silly::ACCESS_CAP_TIME_FMT);
    compile_ok("%{msec}t", silly::ACCESS_CAP_TIME_FMT);
    compile_ok("%{usec}t", silly::ACCESS_CAP_TIME_FMT);
    compile_ok("%{msec_frac}t", silly::ACCESS_CAP_TIME_FMT);
    compile_ok("%{usec_frac}t", silly::ACCESS_CAP_TIME_FMT);
    compile_ok("%{%Y-%m-%dT%H:%M:%S}t", silly::ACCESS_CAP_TIME_FMT);
    compile_ok("%{Referer}i", silly::ACCESS_FIELD_REFERER);
    compile_ok("%{User-agent}i", silly::ACCESS_FIELD_AGENT);
    compile_ok("%{X-Custom}i", silly::ACCESS_FIELD_HEADERS);
    compile_ok("%{X-Resp}o", silly::ACCESS_CAP_RESP_HEADERS);
    compile_ok("%{REMOTE_USER}e", silly::ACCESS_CAP_ENV_VARS);
}

fn test_all_64_extensions() {
    compile_ok("%{duration}x", silly::ACCESS_FIELD_DURATION);
    compile_ok("%{error}x", silly::ACCESS_FIELD_ERROR);
    compile_ok("%{connection-id}x", silly::ACCESS_CAP_REQ_IDS);
    compile_ok("%{request-id}x", silly::ACCESS_CAP_REQ_IDS);
    compile_ok("%{http1.request-index}x", silly::ACCESS_CAP_REQ_IDS);
    compile_ok("%{request-header-bytes}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{request-header-count}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{request-header-text-bytes}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{request-body-bytes}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{response-header-bytes}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{response-header-count}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{response-header-text-bytes}x", silly::ACCESS_CAP_HDR_BYTES);
    compile_ok("%{connect-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{request-header-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{request-body-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{request-total-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{process-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{response-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{total-time}x", silly::ACCESS_CAP_TIMING);
    compile_ok("%{cc-name}x", silly::ACCESS_CAP_TCP_INFO);
    compile_ok("%{delivery-rate}x", silly::ACCESS_CAP_TCP_INFO);
    compile_ok("%{ssl.backend}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.protocol-version}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.cipher}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.cipher-bits}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.session-reused}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.session-id}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.server-name}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.negotiated-protocol}x", silly::ACCESS_CAP_TLS);
    compile_ok("%{ssl.ech.config-id}x", silly::ACCESS_CAP_TLS_ECH);
    compile_ok("%{ssl.ech.kem}x", silly::ACCESS_CAP_TLS_ECH);
    compile_ok("%{ssl.ech.cipher}x", silly::ACCESS_CAP_TLS_ECH);
    compile_ok("%{ssl.ech.cipher-bits}x", silly::ACCESS_CAP_TLS_ECH);
    compile_ok("%{http2.stream-id}x", silly::ACCESS_CAP_PROTOCOL);
    compile_ok("%{http2.priority.received}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{http2.priority.received.exclusive}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{http2.priority.received.parent}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{http2.priority.received.weight}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{http2.priority.actual}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{http2.priority.actual.parent}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{http2.priority.actual.weight}x", silly::ACCESS_CAP_H2_PRIORITY);
    compile_ok("%{extensible-priorities}x", silly::ACCESS_CAP_EXT_PRIORITY);
    compile_ok("%{http3.stream-id}x", silly::ACCESS_CAP_PROTOCOL);
    compile_ok("%{http3.qpack-blocked}x", silly::ACCESS_CAP_QUIC);
    compile_ok("%{http3.quic-version}x", silly::ACCESS_CAP_QUIC);
    compile_ok("%{http3.quic-stats}x", silly::ACCESS_CAP_QUIC);
    compile_ok("%{http3.request-stream-bytes}x", silly::ACCESS_CAP_QUIC);
    compile_ok("%{http3.response-stream-bytes}x", silly::ACCESS_CAP_QUIC);
    compile_ok("%{proxy.idle-time}x", silly::ACCESS_CAP_PROXY_TIMING);
    compile_ok("%{proxy.connect-time}x", silly::ACCESS_CAP_PROXY_TIMING);
    compile_ok("%{proxy.request-time}x", silly::ACCESS_CAP_PROXY_TIMING);
    compile_ok("%{proxy.process-time}x", silly::ACCESS_CAP_PROXY_TIMING);
    compile_ok("%{proxy.response-time}x", silly::ACCESS_CAP_PROXY_TIMING);
    compile_ok("%{proxy.total-time}x", silly::ACCESS_CAP_PROXY_TIMING);
    compile_ok("%{proxy.request-bytes}x", silly::ACCESS_CAP_PROXY_BYTES);
    compile_ok("%{proxy.request-bytes-header}x", silly::ACCESS_CAP_PROXY_BYTES);
    compile_ok("%{proxy.request-bytes-body}x", silly::ACCESS_CAP_PROXY_BYTES);
    compile_ok("%{proxy.response-bytes}x", silly::ACCESS_CAP_PROXY_BYTES);
    compile_ok("%{proxy.response-bytes-header}x", silly::ACCESS_CAP_PROXY_BYTES);
    compile_ok("%{proxy.response-bytes-body}x", silly::ACCESS_CAP_PROXY_BYTES);
    compile_ok("%{proxy.ssl.backend}x", silly::ACCESS_CAP_PROXY_TLS);
    compile_ok("%{proxy.ssl.protocol-version}x", silly::ACCESS_CAP_PROXY_TLS);
    compile_ok("%{proxy.ssl.cipher}x", silly::ACCESS_CAP_PROXY_TLS);
    compile_ok("%{proxy.ssl.cipher-bits}x", silly::ACCESS_CAP_PROXY_TLS);
    compile_ok("%{proxy.ssl.session-reused}x", silly::ACCESS_CAP_PROXY_TLS);
    compile_ok("%{proxy.ssl.session-id}x", silly::ACCESS_CAP_PROXY_TLS);
}

fn test_json_unquoting() {
    let compiled = silly::access_log_compile(
        "{\"orig\":\"%<s\",\"port\":\"%{local}p\",\"conn\":\"%{connection-id}x\"}",
        silly::AccessLogEscape.JSON,
    );
    assert(compiled.valid);
    assert(compiled.op_count == 7);
    assert(compiled.ops[1].quoted);
    assert(compiled.ops[3].quoted);
    assert(compiled.ops[5].quoted);
}

fn test_malformed_tokens() {
    compile_err("%{bogus}x", "%{bogus}x");
    compile_err("%{foo}p", "%{foo}p");
    compile_err("%<x", "%<x");
    compile_err("%<", "%<");
    compile_err("%<{bad name}o", "%<{bad name}o");
    compile_err("%{}t", "%{}t");
    compile_err("%{}e", "%{}e");
    compile_err("%{}o", "%{}o");
    var long_time: u8[>..] = "%{";
    for i in 0..97 {
        long_time.push('a');
    }
    long_time.append("}t");
    let compiled = silly::access_log_compile(long_time, silly::AccessLogEscape.Apache);
    assert(!compiled.valid);
    assert(compiled.error_token.len > 0);
}

fn::main() {
    access_tokens_test::test_narrow_format();
    access_tokens_test::test_core_and_time_tokens();
    access_tokens_test::test_all_64_extensions();
    access_tokens_test::test_json_unquoting();
    access_tokens_test::test_malformed_tokens();
}
