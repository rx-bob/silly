namespace error_log_subject;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

enum Route {
    Page
}

const EMPTY_ROUTE_ACTIONS: Route[0] = [];

struct Formatted {
}

struct Enqueued {
}

fn setting(value: i64) -> silly::RequestErrorLog {
    return if value == 1 {
        silly::RequestErrorLog.On
    } else if value == 2 {
        silly::RequestErrorLog.Off
    } else {
        silly::RequestErrorLog.Inherit
    };
}

fn select(connection: silly::Connection&, global: bool, host: i64, path: i64, scope: i64) {
    let entries: silly::RouteEntry<Route>[0] = [];
    let segments: silly::RouteSegment[0] = [];
    let policies: silly::ResponsePolicyEntry[5] = [
        silly::ResponsePolicyEntry {
            prefix_start: 0,
            prefix_bytes: 0,
            scope: 0,
            request_errors: setting(if global {
                1
            } else {
                2
            }),
            ..
        },
        silly::ResponsePolicyEntry {
            prefix_start: 0,
            prefix_bytes: 0,
            scope: 1,
            request_errors: setting(host),
            ..
        },
        silly::ResponsePolicyEntry {
            prefix_start: 0,
            prefix_bytes: 2,
            scope: 1,
            request_errors: setting(path),
            ..
        },
        silly::ResponsePolicyEntry {
            prefix_start: 0,
            prefix_bytes: 2,
            scope: 2,
            request_errors: setting(if path == 1 {
                2
            } else {
                1
            }),
            ..
        },
        silly::ResponsePolicyEntry {
            prefix_start: 2,
            prefix_bytes: 2,
            scope: 1,
            request_errors: setting(if path == 1 {
                2
            } else {
                1
            }),
            ..
        },
    ];
    let plan = silly::RoutePlan<Route> {
        entries: entries,
        segments: segments,
        bytes: "/a/b",
        limits: silly::RouteLimits {
        },
        issue: silly::RouteIssue {
        },
        prefix_actions: EMPTY_ROUTE_ACTIONS,
        response_policies: policies,
        ..
    };
    connection.response_policy.emit_request_errors = silly::selected_request_errors(plan, scope, "/a/nested");
    assert(silly::global_request_errors(plan) == global);
}

fn formatted(logger: const quill::Logger&, reason: const u8[:], status: i32,
    system_error: i32, transport_code: i64, request_id: const u8[:]) -> quill::Ev {
    assert(qput(Formatted {
        }));
    return silly::format_request_failure(logger, reason, status, system_error, transport_code, request_id);
}

fn enqueued(logger: const quill::Logger&, level: quill::Level, fields: u8[:]) {
    assert(qput(Enqueued {
        }));
}

fn terminal(connection: silly::Connection&, reason: i64, enabled: bool, attempts: i64&) {
    var logger = silly::DISABLED_LOGGER;
    logger.cfg.level = if enabled {
        quill::INFO
    } else {
        quill::OFF
    };
    silly::report_request_failure_with(connection, logger, if reason == 1 {
            "body_truncated"
        } else {
            "write_error"
        },
        false, 400, silly::RequestFailureCodes {
        }, formatted, enqueued);
    let form, did_form = qpoll<Formatted>();
    let send, did_send = qpoll<Enqueued>();
    assert(did_form == did_send);
    let extra_form, extra_formatted = qpoll<Formatted>();
    let extra_send, extra_sent = qpoll<Enqueued>();
    assert(!extra_formatted);
    assert(!extra_sent);
    if did_send {
        attempts += 1;
    }
}

fn snapshot(connection: silly::Connection&, attempts: i64) -> u8[>..] {
    let first = if connection.first_request_failure == "body_truncated" {
        1
    } else if connection.first_request_failure == "write_error" {
        2
    } else {
        assert(connection.first_request_failure.len == 0);
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"generation\":", connection.request_generation,
        ",\"emit\":", connection.response_policy.emit_request_errors, ",\"first\":", first,
        ",\"attempts\":", attempts, "}}");
}
