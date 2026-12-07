namespace access_log_subject;

import silly from "../../../..";

import std;

enum Route {
    Home
}
struct Attempt {
    id: i64,
    accepted: bool,
    bytes: u8[..64] = [],
}

fn register(router: silly::Router<Route>&, path: u8[:]) {
    router.access_log(silly::AccessLog {
            path: path,
            format: "%b %{error}x",
            has_format: true,
        });
}

fn select(connection: silly::Connection&, plan: silly::RoutePlan<Route>&, scope: i64) {
    let host = silly::HostContext {
        authority: if scope == 0 {
            "unknown.example"
        } else {
            "home.example"
        },
        port: 80,
        ..
    };
    connection.host_selection = silly::host_select(plan, host);
    let target = if scope == 2 {
        "/a/page"
    } else {
        "/other"
    };
    let matched = silly::match_host_route(plan, host, "GET", target);
    connection.access_selection = silly::effective_access_logs(plan.access_log, connection.host_selection,
        target, matched.route_id);
    connection.completion_pending = true;
}

fn project_write(connection: silly::Connection&, payload: i64, framing: i64) {
    var cursor = silly::WireCursor {
    };
    let parts = silly::WireParts {
        prefix: "frame"[..framing],
        payload: "hello"[..payload],
        ..
    };
    let before = cursor;
    silly::apply_wire_write(cursor, parts, silly_transport::IoResult {
            status: silly_transport::IoStatus.Ready,
            count: payload + framing,
            ..
        }, payload + framing);
    silly::account_access_payload(connection, before, cursor);
}

fn enqueue(registry: i64, id: i64, record: const u8[:]) -> bool {
    var attempt = Attempt {
        id: id,
        accepted: registry == 1,
        ..
    };
    attempt.bytes.append(record);
    assert(qput(attempt));
    return attempt.accepted;
}

fn finish(connection: silly::Connection&, plan: silly::RoutePlan<Route>&,
    delivered: bool, accepts: bool, ordered: i64&, accepted: i64&) {
    var render_storage: u8[silly::ACCESS_LOG_RECORD_MAX] = [0; silly::ACCESS_LOG_RECORD_MAX];
    var hooks = silly::HookState {
        access_log_registry: if accepts {
            1
        } else {
            2
        },
        access_render_bytes: render_storage,
        ..
    };
    for index in plan.access_log.declarations.len {
        hooks.access_sink_ids[index] = index + 1;
    }
    silly::finish_transfer_with(connection, plan, hooks,
        if delivered {
            silly::TransferOutcome.Delivered
        } else {
            silly::TransferOutcome.Cancelled
        },
        silly::no_server_observer, enqueue);
    for _ in plan.access_log.declarations.len {
        let attempt, exists = qpoll<Attempt>();
        if !exists {
            break;
        }
        ordered = ordered * 10 + attempt.id;
        if attempt.accepted {
            accepted = accepted * 10 + attempt.id;
        }
        assert(attempt.bytes == str(connection.access_payload_bytes, " ", connection.first_request_failure, "\n"));
    }
    let extra, exists = qpoll<Attempt>();
    assert(!exists);
}

fn snapshot(connection: silly::Connection&, scope: i64, ordered: i64, accepted: i64) -> u8[>..] {
    let first = if connection.first_request_failure == "body_truncated" {
        1
    } else if connection.first_request_failure == "write_error" {
        2
    } else {
        assert(connection.first_request_failure.len == 0);
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"generation\":", connection.request_generation,
        ",\"pending\":", connection.completion_pending, ",\"scope\":", scope,
        ",\"payload\":", connection.access_payload_bytes, ",\"first\":", first,
        ",\"order\":", ordered, ",\"accepted\":", accepted, "}}");
}
