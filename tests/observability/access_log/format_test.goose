namespace access_format_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn render(text: const u8[:], escape: silly::AccessLogEscape, data: silly::AccessLogData) -> u8[>..] {
    let compiled = silly::access_log_compile(text, escape);
    assert(compiled.valid);
    var out: u8[>..] = [];
    assert(silly::render_access_log(out, text, compiled, data) == silly::AccessLogRenderResult.Ok);
    return out;
}

fn escape_goldens() {
    let bytes: u8[8] = [0x01, '"', '\\', '}', '~', 0x7f, 0x80, 'A'];
    let fields: silly::HeaderView[1] = [silly::HeaderView {
            name: "X-Test",
            value: bytes
        }];
    let data = silly::AccessLogData {
        headers: fields,
        ..
    };
    assert(render("%{X-TEST}i", silly::AccessLogEscape.Apache, data)
        == "\\x01\\x22\\\\x7d\\x7e\\x7f\\x80A\n");
    assert(render("\"%{x-test}i\"", silly::AccessLogEscape.JSON, data)
        == "\"\\u0001\\\"\\\\}\\u007e\\u007f\\u0080A\"\n");
}

fn field_goldens() {
    let fields: silly::HeaderView[4] = [
        silly::HeaderView {
            name: "referer",
            value: " site "
        },
        silly::HeaderView {
            name: "User-Agent",
            value: "agent"
        },
        silly::HeaderView {
            name: "USER-AGENT",
            value: "second"
        },
        silly::HeaderView {
            name: "X-Empty",
            value: ""
        },
    ];
    let data = silly::AccessLogData {
        peer: "127.0.0.1",
        authority: "localhost:8080",
        method: "GET",
        request_line: "GET /?q=raw HTTP/1.1",
        timestamp: "[07/Dec/2026:12:00:00 +0100]",
        status: 200,
        payload_bytes: 2,
        duration_us: 1234567,
        error: "",
        headers: fields,
    };
    assert(render(silly::ACCESS_LOG_COMBINED, silly::AccessLogEscape.Apache, data)
        == "127.0.0.1 - - [07/Dec/2026:12:00:00 +0100] \"GET /?q=raw HTTP/1.1\" 200 2 \"site\" \"agent\"\n");
    let json = "{\"method\":\"%m\",\"empty\":\"%{X-Empty}i\",\"missing\":\"%{Not-Found}i\",\"error\":\"%{error}x\"}";
    assert(render(json, silly::AccessLogEscape.JSON, data)
        == "{\"method\":\"GET\",\"empty\":\"\",\"missing\":null,\"error\":\"\"}\n");
    assert(render("%%%m%V %{duration}x", silly::AccessLogEscape.Apache, data)
        == "%GETlocalhost:8080 1.234567\n");
    assert(render("literal", silly::AccessLogEscape.Apache, data) == "literal\n");
    assert(render("", silly::AccessLogEscape.Apache, data) == "\n");
}

fn duration_goldens() {
    let zero = silly::AccessLogData {
        duration_us: 0,
        ..
    };
    let whole = silly::AccessLogData {
        duration_us: 3000000,
        ..
    };
    let fraction = silly::AccessLogData {
        duration_us: 1,
        ..
    };
    let missing = silly::AccessLogData {
    };
    assert(render("%{duration}x", silly::AccessLogEscape.Apache, zero) == "0\n");
    assert(render("%{duration}x", silly::AccessLogEscape.Apache, whole) == "3\n");
    assert(render("%{duration}x", silly::AccessLogEscape.Apache, fraction) == "0.000001\n");
    assert(render("%{duration}x %s %l %u", silly::AccessLogEscape.Apache, missing) == "- - - -\n");
    assert(render("\"%{duration}x\" %s", silly::AccessLogEscape.JSON, missing) == "null null\n");
}

fn compile_and_bounds() {
    let brief = silly::access_log_compile("%m %s %b", silly::AccessLogEscape.Apache);
    assert(brief.valid);
    assert(brief.required_fields == (silly::ACCESS_FIELD_M | silly::ACCESS_FIELD_S | silly::ACCESS_FIELD_B));
    let combined = silly::access_log_compile(silly::ACCESS_LOG_COMBINED, silly::AccessLogEscape.Apache);
    assert(combined.valid);
    assert((combined.required_fields & silly::ACCESS_FIELD_HEADERS) == silly::ACCESS_FIELD_HEADERS);
    for error in["%", "%z", "%{broken", "%{}i", "%{protocol}x", "%{bad name}o"] {
        let compiled = silly::access_log_compile(error, silly::AccessLogEscape.Apache);
        assert(!compiled.valid);
        assert(compiled.error_token.len > 0);
    }
    var large: u8[>..] = [];
    large.resize(silly::ACCESS_LOG_RECORD_MAX - 1, 'x');
    let data = silly::AccessLogData {
    };
    let compiled = silly::access_log_compile(large, silly::AccessLogEscape.Apache);
    var output: u8[>..] = [];
    assert(silly::render_access_log(output, large, compiled, data) == silly::AccessLogRenderResult.Ok);
    assert(output.len == silly::ACCESS_LOG_RECORD_MAX);
    output.clear();
    output.append("sentinel");
    large.push('x');
    let too_big = silly::access_log_compile(large, silly::AccessLogEscape.JSON);
    assert(silly::render_access_log(output, large, too_big, data) == silly::AccessLogRenderResult.Overflow);
    assert(output == "sentinel");
}

fn::main() {
    access_format_test::escape_goldens();
    access_format_test::field_goldens();
    access_format_test::duration_goldens();
    access_format_test::compile_and_bounds();
}
