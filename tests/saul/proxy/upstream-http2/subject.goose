namespace upstream_http2_subject;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.types;

extern fn silly_upstream_http2_replay(
    out: i64[:], event: i64, args: const i64[:], url: const u8[:]) -> i64;

fn observed(output: u8[>..]&, label: u8[:], action: u8[:], fields: i64[:]) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"ratio\":",
        fields[0], ",\"force_cleartext\":", fields[1] != 0, ",\"max_streams\":", fields[2],
        ",\"ratio_acc\":", fields[3], ",\"sessions_live\":", fields[4],
        ",\"sessions_created\":", fields[5], ",\"session_overflows\":", fields[6],
        ",\"last_mode\":", fields[7], ",\"last_h2_lookup\":", fields[8] != 0,
        ",\"last_session_reused\":", fields[9] != 0, ",\"last_session_streams\":", fields[10],
        ",\"last_session_max\":", fields[11], ",\"last_overflow\":", fields[12] != 0, "}}\n");
}

fn step_config(output: u8[>..]&, fields: i64[:], label: u8[:], args: i64[:]) {
    assert(silly_upstream_http2_replay(fields, 0, args, "") == 0);
    var action = str("{\"name\":\"configure_root\",\"args\":[");
    for index in args.len {
        if index > 0 {
            action.push(',');
        }
        action.append(str(args[index]));
    }
    action.append("]}");
    observed(output, label, action, fields);
}

fn step_request(output: u8[>..]&, fields: i64[:], label: u8[:], args: i64[:], url: const u8[:]) {
    assert(silly_upstream_http2_replay(fields, 1, args, url) == 0);
    let bool_idx: i64[5] = [0, 2, 4, 5, 8];
    var action = str("{\"name\":\"dispatch_request\",\"args\":[");
    for index in 11 {
        if index > 0 {
            action.push(',');
        }
        var is_bool = false;
        for bi in bool_idx {
            if index == bi {
                is_bool = true;
            }
        }
        if is_bool {
            action.append(if args[index] != 0 {
                "true"
            } else {
                "false"
            });
        } else {
            action.append(str(args[index]));
        }
    }
    action.append("]}");
    observed(output, label, action, fields);
}

fn step_session(output: u8[>..]&, fields: i64[:], label: u8[:], args: i64[:], url: const u8[:]) {
    assert(silly_upstream_http2_replay(fields, 2, args, url) == 0);
    let sess_args: i64[8] = [1, args[3], args[5], args[6], args[7], args[8], args[9], args[10]];
    let bool_idx: i64[3] = [0, 2, 5];
    var action = str("{\"name\":\"dispatch_session\",\"args\":[");
    for index in 8 {
        if index > 0 {
            action.push(',');
        }
        var is_bool = false;
        for bi in bool_idx {
            if index == bi {
                is_bool = true;
            }
        }
        if is_bool {
            action.append(if sess_args[index] != 0 {
                "true"
            } else {
                "false"
            });
        } else {
            action.append(str(sess_args[index]));
        }
    }
    action.append("]}");
    observed(output, label, action, fields);
}

fn trace() -> u8[>..] {
    let default_resolved = silly_client::resolve_client_http2_options(
        silly_client::UpstreamHttp2Options {
            ..
        }
    );
    assert(default_resolved.ok);
    assert(default_resolved.policy.ratio == 0);
    assert(!default_resolved.policy.force_cleartext);
    assert(default_resolved.policy.max_concurrent_streams == 100);

    var output: u8[>..] = [];
    var fields: i64[13] = [0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    observed(output, "init", "[]", fields);

    step_config(output, fields, "root-inherit", [101, 2, 0]);
    step_request(output, fields, "ratio0-bypass",
        [1, 0, 0, 100, 0, 1, 0, 100, 0, 100, 1000, 0, 0], "https://origin1.test:8443");
    step_request(output, fields, "http-no-force",
        [0, 100, 0, 100, 0, 1, 0, 100, 0, 100, 1000, 0, 0], "http://origin1.test:8080");
    step_request(output, fields, "http-partial-ratio",
        [0, 50, 1, 100, 0, 1, 0, 100, 0, 100, 1000, 0, 0], "http://origin1.test:8080");
    step_request(output, fields, "https-partial-miss",
        [1, 50, 0, 100, 0, 1, 0, 100, 0, 100, 1000, 0, 0], "https://origin1.test:8443");
    step_request(output, fields, "https-partial-hit",
        [1, 50, 0, 100, 0, 0, 0, 100, 0, 100, 1000, 0, 0], "https://origin1.test:8443");
    step_request(output, fields, "proxy-proto-isolated",
        [1, 100, 0, 100, 1, 1, 1, 100, 0, 110, 1000, 0, 0], "https://origin1.test:8443");

    step_config(output, fields, "cap2-reset", [100, 0, 2]);
    step_session(output, fields, "cap2-s1-open",
        [1, 100, 0, 2, 0, 0, 0, 2, 0, 200, 1000, 0, 0], "https://origin2.test:8443");
    step_session(output, fields, "cap2-s1-mux",
        [1, 100, 0, 2, 0, 1, 1, 2, 0, 210, 1000, 0, 0], "https://origin2.test:8443");
    step_session(output, fields, "cap2-overflow-new",
        [1, 100, 0, 2, 0, 1, 2, 2, 0, 220, 1000, 0, 0], "https://origin2.test:8443");
    step_session(output, fields, "tls-partition-isolated",
        [1, 100, 0, 2, 0, 0, 1, 2, 0, 230, 1000, 0, 0], "https://origin2.test:8443");
    step_session(output, fields, "idle-s1-open",
        [1, 100, 0, 2, 0, 0, 0, 2, 0, 240, 1000, 0, 0], "https://origin3.test:8443");
    step_session(output, fields, "idle-expired-new",
        [1, 100, 0, 2, 0, 1, 0, 2, 0, 1000, 1000, 1, 0], "https://origin3.test:8443");
    step_session(output, fields, "h1-fallback-no-mux",
        [1, 100, 0, 2, 0, 1, 1, 2, 1, 1010, 2000, 0, 2], "https://origin2.test:8443");

    return output;
}
