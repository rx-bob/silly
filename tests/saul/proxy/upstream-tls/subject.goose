namespace upstream_tls_subject;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.types;

extern fn silly_upstream_tls_replay(
    out: i64[:], event: i64, args: const i64[:], url: const u8[:], ca: const u8[:]) -> i64;

fn observed(output: u8[>..]&, label: u8[:], action: u8[:], fields: i64[:]) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"verify_peer\":",
        fields[0], ",\"ca_id\":", fields[1], ",\"cache_mode\":", fields[2], ",\"capacity\":",
        fields[3], ",\"lifetime_ms\":", fields[4], ",\"scope_id\":", fields[5],
        ",\"entries_live\":", fields[6], ",\"lookups\":", fields[7], ",\"hits\":", fields[8],
        ",\"misses\":", fields[9], ",\"evictions\":", fields[10], ",\"expiries\":", fields[11],
        ",\"last_resumed\":", fields[12] != 0, ",\"last_lookup_performed\":", fields[13] != 0,
        ",\"last_verify_enforced\":", fields[14] != 0, "}}\n");
}

fn step_config(output: u8[>..]&, fields: i64[:], label: u8[:], args: i64[:], ca: const u8[:]) {
    assert(silly_upstream_tls_replay(fields, 0, args, "", ca) == 0);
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

fn step_dispatch(output: u8[>..]&, fields: i64[:], label: u8[:], args: i64[:], url: const u8[:],
    ca: const u8[:]) {
        assert(silly_upstream_tls_replay(fields, 1, args, url, ca) == 0);
        let bool_idx: i64[5] = [0, 3, 7, 8, 10];
        var action = str("{\"name\":\"dispatch_request\",\"args\":[");
        for index in args.len {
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

fn trace() -> u8[>..] {
    let default_resolved = silly_client::resolve_client_tls_options(silly_client::ClientOptions {
        ..
    });
    assert(default_resolved.ok);
    assert(default_resolved.policy.verify_peer == silly_client::UpstreamTlsVerify.Verify);

    var output: u8[>..] = [];
    var fields: i64[15] = [1, 0, 1, 4096, 86400000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    observed(output, "init", "[]", fields);

    step_config(output, fields, "root-inherit", [2, 0, 2, 4096, 86400000, 0], "");
    step_config(output, fields, "cap2-ttl1000", [1, 0, 1, 2, 1000, 0], "");

    step_dispatch(output, fields, "http-bypass",
        [0, 1, 0, 1, 0, 1, 100, 1, 0, 0, 0], "http://127.0.0.1:8080/a", "");
    step_dispatch(output, fields, "disabled-bypass",
        [1, 1, 0, 0, 0, 1, 100, 1, 0, 0, 0], "https://origin1.test:8443/a", "");

    step_dispatch(output, fields, "o1-verify-miss",
        [1, 1, 1, 1, 1, 1, 1000, 1, 0, 0, 0], "https://origin1.test:8443/a", "/ca1.pem");
    step_dispatch(output, fields, "o1-verify-hit",
        [1, 1, 1, 1, 1, 1, 1500, 1, 1, 1000, 0], "https://origin1.test:8443/a", "/ca1.pem");

    step_dispatch(output, fields, "o1-skip-isolated",
        [1, 0, 1, 1, 1, 1, 1500, 1, 0, 0, 0], "https://origin1.test:8443/a", "/ca1.pem");
    step_dispatch(output, fields, "o1-ca2-isolated",
        [1, 1, 2, 1, 1, 1, 1500, 1, 0, 0, 0], "https://origin1.test:8443/a", "/ca2.pem");

    step_dispatch(output, fields, "o2-verify-miss",
        [1, 1, 1, 1, 1, 2, 1600, 1, 0, 0, 0], "https://origin2.test:8443/a", "/ca1.pem");
    step_dispatch(output, fields, "o3-evicts-o1",
        [1, 1, 1, 1, 1, 3, 1700, 1, 0, 0, 1], "https://origin3.test:8443/a", "/ca1.pem");

    step_dispatch(output, fields, "o2-ttl-equality-expires",
        [1, 1, 1, 1, 1, 2, 2600, 1, 1, 1600, 1], "https://origin2.test:8443/a", "/ca1.pem");

    return output;
}
