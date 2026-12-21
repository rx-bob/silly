import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn test_basic_auth_and_reset() {
    var telemetry: silly::AccessTelemetry[1] = [silly::AccessTelemetry {
    }];
    var hooks = silly::HookState {
        access_telemetry: telemetry,
        next_connection_id: 7,
        ..
    };
    hooks.access_telemetry[0].connection_id = 7;

    var conn = silly::Connection {
        slot: 0,
        request_generation: 1,
        ..
    };
    conn.access_selection.fields = silly::ACCESS_FIELD_U | silly::ACCESS_CAP_ENV_VARS;

    // "alice:s3cr3t" in base64 is "YWxpY2U6czNjcjN0"
    let parsed = silly::ParsedHead {
        target: "/",
        head_bytes: 0,
        ..
    };
    var idx_entries: silly::HeaderIndexEntry[1] = [silly::HeaderIndexEntry {
        field_index: 0,
        ..
    }; 1];
    let headers: silly::HeaderView[1] = [
        silly::HeaderView {
            name: "Authorization",
            value: "Basic YWxpY2U6czNjcjN0",
        },
    ];
    silly::capture_http1_request_telemetry(hooks, conn, parsed, idx_entries, headers, "");
    assert(hooks.access_telemetry[0].connection_id == 7);
    assert(hooks.access_telemetry[0].http1_request_index == 1);
    assert(hooks.access_telemetry[0].request_id == 1);
    assert(hooks.access_telemetry[0].remote_user_bytes == 5);
    assert(hooks.access_telemetry[0].remote_user[..5] == "alice");

    // Reset on next keep-alive request preserves connection_id and clears remote_user
    silly::reset_slot_access_telemetry(hooks, 0);
    assert(hooks.access_telemetry[0].connection_id == 7);
    assert(hooks.access_telemetry[0].http1_request_index == -1);
    assert(hooks.access_telemetry[0].remote_user_bytes == 0);
}

fn test_set_log_env() {
    var env = silly::AccessEnvVars {
    };
    let req_off = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    var header_fields: silly::HeaderField[>..] = [];
    var header_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var info_state = silly::InformationalOutput {
    };
    var info_bytes: u8[64] = [0; 64];
    var offer = silly::InformationalOffer {
        state: info_state,
        bytes: info_bytes,
        access_env: env,
        ..
    };
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: header_fields,
        header_bytes: header_bytes,
        output: output,
        ..
    };
    var app: i64 = 0;
    var ctx_off = silly::Context<i64, i64> {
        request: req_off,
        response: resp,
        app: app,
        informational_output: offer,
        ..
    };
    silly::set_log_env(ctx_off, "USER_TIER", "gold");
    assert(env.count == 0);

    let req_on = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    resp.access_telemetry_mask = silly::ACCESS_CAP_ENV_VARS;
    var ctx_on = silly::Context<i64, i64> {
        request: req_on,
        response: resp,
        app: app,
        informational_output: offer,
        ..
    };
    silly::set_log_env(ctx_on, "USER_TIER", "gold");
    assert(env.count == 1);
    let e = env.entries[0];
    assert(env.storage[e.name_start..e.name_start + e.name_bytes] == "USER_TIER");
    assert(env.storage[e.val_start..e.val_start + e.val_bytes] == "gold");
}

fn test_zero_sidecar_on_narrow_formats() {
    let hooks = silly::HookState {
    };
    assert(hooks.access_telemetry.len == 0);
}

fn main() {
    test_zero_sidecar_on_narrow_formats();
    test_basic_auth_and_reset();
    test_set_log_env();
    print("telemetry_sidecar_test passed\n");
}
