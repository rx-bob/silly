import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn set_single_resp_header(resp: silly::Response&, name: const u8[:], value: const u8[:]) {
    resp.header_fields.clear();
    resp.header_bytes.clear();
    let name_start = resp.header_bytes.len;
    resp.header_bytes.append(name);
    let value_start = resp.header_bytes.len;
    resp.header_bytes.append(value);
    resp.header_fields.push(silly::HeaderField {
        name_start: name_start,
        name_bytes: name.len,
        value_start: value_start,
        value_bytes: value.len,
    });
}

fn test_http1_orig_vs_final_response_capture() {
    var telemetry_slots: silly::AccessTelemetry[1] = [silly::AccessTelemetry {
    }; 1];
    var hooks = silly::HookState {
        access_telemetry: telemetry_slots,
        ..
    };
    var conn = silly::Connection {
        slot: 0,
        access_selection: silly::AccessLogSelection {
            fields: silly::ACCESS_CAP_ORIG_RESP | silly::ACCESS_CAP_RESP_HEADERS,
            ..
        },
        ..
    };
    silly::reset_slot_access_telemetry(hooks, 0);
    hooks.access_telemetry[0].capture_mask = silly::ACCESS_CAP_ORIG_RESP | silly::ACCESS_CAP_RESP_HEADERS;

    var fields: silly::HeaderField[>..] = [];
    var header_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        status: 200,
        header_fields: fields,
        header_bytes: header_bytes,
        output: output,
        ..
    };
    set_single_resp_header(resp, "X-Rewrite", "before");
    silly::capture_http1_orig_response(hooks, conn, resp);

    resp.status = 201;
    set_single_resp_header(resp, "X-Rewrite", "after");
    // Second orig capture must be a no-op because orig_frozen is true.
    silly::capture_http1_orig_response(hooks, conn, resp);
    silly::capture_http1_response_head_telemetry(hooks, conn, resp, 64);

    assert(hooks.access_telemetry[0].orig_status == 200);
    assert(hooks.access_telemetry[0].orig_frozen);
    let orig_val = silly::access_resp_header_value(hooks.access_telemetry[0].orig_resp_headers, "X-Rewrite");
    assert(orig_val.present);
    assert(orig_val.value == "before");

    let final_val = silly::access_resp_header_value(hooks.access_telemetry[0].final_resp_headers, "X-Rewrite");
    assert(final_val.present);
    assert(final_val.value == "after");
}

fn test_http1_extensible_priorities_and_phase_timings() {
    var telemetry_slots: silly::AccessTelemetry[1] = [silly::AccessTelemetry {
    }; 1];
    var hooks = silly::HookState {
        access_telemetry: telemetry_slots,
        ..
    };
    var conn = silly::Connection {
        slot: 0,
        access_selection: silly::AccessLogSelection {
            fields: silly::ACCESS_CAP_EXT_PRIORITY | silly::ACCESS_CAP_TIMING | silly::ACCESS_CAP_TIME_FMT,
            ..
        },
        ..
    };
    silly::reset_slot_access_telemetry(hooks, 0);
    silly::capture_http1_request_start_timing(hooks, conn);

    let parsed = silly::ParsedHead {
        target: "/index.html",
        head_bytes: 32,
        ..
    };
    var idx_entries: silly::HeaderIndexEntry[1] = [silly::HeaderIndexEntry {
        field_index: 0,
        ..
    }; 1];
    var hdrs: silly::HeaderView[1] = [silly::HeaderView {
        name: "Priority",
        value: "u=1, i"
    }];
    silly::capture_http1_request_telemetry(hooks, conn, parsed, idx_entries, hdrs, "example.com");

    silly::capture_http1_head_timing(hooks, conn);
    silly::capture_http1_body_timing(hooks, conn);

    var fields: silly::HeaderField[>..] = [];
    var header_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        status: 200,
        header_fields: fields,
        header_bytes: header_bytes,
        output: output,
        ..
    };
    silly::capture_http1_response_head_telemetry(hooks, conn, resp, 40);
    silly::capture_http1_completion_telemetry(hooks, conn);

    let t = hooks.access_telemetry[0];
    assert(t.h2.extensible_priorities[..t.h2.extensible_priorities_bytes] == "u=1, i");
    assert(t.timing.accepted_us >= 0);
    assert(t.timing.request_us >= t.timing.accepted_us);
    assert(t.timing.head_us >= t.timing.request_us);
    assert(t.timing.body_us >= t.timing.head_us);
    assert(t.timing.final_us >= t.timing.body_us);
    assert(t.timing.terminal_us >= t.timing.final_us);
    assert(t.timing.wall_us > 0);
}

fn test_http1_narrow_format_skips_timing_and_wall_clock() {
    var telemetry_slots: silly::AccessTelemetry[1] = [silly::AccessTelemetry {
    }; 1];
    var hooks = silly::HookState {
        access_telemetry: telemetry_slots,
        ..
    };
    var conn = silly::Connection {
        slot: 0,
        access_selection: silly::AccessLogSelection {
            fields: silly::ACCESS_FIELD_S,
            ..
        },
        ..
    };
    silly::reset_slot_access_telemetry(hooks, 0);
    silly::capture_http1_request_start_timing(hooks, conn);
    silly::capture_http1_head_timing(hooks, conn);
    silly::capture_http1_body_timing(hooks, conn);
    silly::capture_http1_completion_telemetry(hooks, conn);

    let t = hooks.access_telemetry[0];
    assert(t.timing.accepted_us == -1);
    assert(t.timing.request_us == -1);
    assert(t.timing.head_us == -1);
    assert(t.timing.body_us == -1);
    assert(t.timing.final_us == -1);
    assert(t.timing.terminal_us == -1);
    assert(t.timing.wall_us == -1);
}

fn main() {
    test_http1_orig_vs_final_response_capture();
    test_http1_extensible_priorities_and_phase_timings();
    test_http1_narrow_format_skips_timing_and_wall_clock();
    print("http1_telemetry_test passed\n");
}
