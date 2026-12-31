namespace access_log_boundary_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn copy_into(dst: u8[:], src: const u8[:]) -> i64 {
    let n = min(dst.len, src.len);
    for i in 0..n {
        dst[i] = src[i];
    }
    return n;
}

fn test_exact_cap_and_overflow() {
    let fmt_text = "%u %q %{error}x";
    let compiled_apache = silly::access_log_compile(fmt_text, silly::AccessLogEscape.Apache);
    let compiled_json = silly::access_log_compile(fmt_text, silly::AccessLogEscape.JSON);
    assert(compiled_apache.valid);
    assert(compiled_json.valid);

    var t = silly::AccessTelemetry {
    };
    t.remote_user_bytes = copy_into(t.remote_user, "alice\x01");
    t.query_bytes = copy_into(t.query, "k=v\x02");
    let data = silly::AccessLogData {
        error: "bad\x03",
        telemetry: &t,
    };

    var full: u8[256] = [0; 256];
    let apache_len = silly::render_access_log_into(full, fmt_text, compiled_apache, data);
    assert(apache_len > 0);
    assert(full[apache_len - 1] == '\n');

    var exact_apache: u8[256] = [0; 256];
    let got_apache = silly::render_access_log_into(exact_apache[..apache_len], fmt_text, compiled_apache, data);
    assert(got_apache == apache_len);
    assert(silly::render_access_log_into(exact_apache[..apache_len - 1], fmt_text, compiled_apache, data) == -1);

    let json_len = silly::render_access_log_into(full, fmt_text, compiled_json, data);
    assert(json_len > apache_len);
    assert(full[json_len - 1] == '\n');

    var exact_json: u8[256] = [0; 256];
    let got_json = silly::render_access_log_into(exact_json[..json_len], fmt_text, compiled_json, data);
    assert(got_json == json_len);
    assert(silly::render_access_log_into(exact_json[..json_len - 1], fmt_text, compiled_json, data) == -1);
}

fn test_clamped_oversized_counts() {
    let fmt_text = "%u %q";
    let compiled = silly::access_log_compile(fmt_text, silly::AccessLogEscape.Apache);
    assert(compiled.valid);

    var t = silly::AccessTelemetry {
    };
    t.remote_user_bytes = 999999;
    t.query_bytes = 999999;
    let data = silly::AccessLogData {
        telemetry: &t,
    };

    var out: u8[4096] = [0; 4096];
    let n = silly::render_access_log_into(out, fmt_text, compiled, data);
    assert(n > 0);
    assert(out[n - 1] == '\n');
}

fn::main() {
    access_log_boundary_test::test_exact_cap_and_overflow();
    access_log_boundary_test::test_clamped_oversized_counts();
    print("access_log_boundary_test passed\n");
}
