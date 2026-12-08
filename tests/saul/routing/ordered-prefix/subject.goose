namespace ordered_prefix_subject;

import route_test from "../../../routing/route_test";
import silly from "../../../../";

enum ChainAction {
    Decline,
    DeclineAgain,
    Accept,
    Parent,
}

struct ChainApp {
    calls: ChainAction[..4] = [],
    cleanups: i64 = 0,
}

struct CursorProjection {
    phase: i64 = 0,
    cursor: i64 = 0,
    action_count: i64 = 0,
    matched_prefix: i64 = 0,
    attempts: i64 = 0,
}

type ChainContext = silly::Context<ChainApp, silly::NoStream>;

fn trace() -> i64[>..] {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/", [route_test::Action.Root]);
    router.prefix("/shop", [route_test::Action.Static]);
    router.prefix("/shop/", [route_test::Action.Update]);
    router.prefix("/shop/icons", [route_test::Action.Captured]);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var result: i64[>..] = [];
    append_match(result, plan, "/shop/icons/new", route_test::Action.Captured, 11);
    append_match(result, plan, "/shop/icons-old", route_test::Action.Update, 6);
    append_match(result, plan, "/shop/%69cons/photo?size=small", route_test::Action.Captured, 13);
    append_match(result, plan, "/shop/old/../icons", route_test::Action.Captured, 18);
    return result;
}

fn append_match(result: i64[>..]&, plan: silly::RoutePlan<route_test::Action>, target: u8[:],
    action: route_test::Action, suffix: i64) {
    let selected = silly::match_route(plan, "GET", target);
    assert(selected.result == silly::RouteMatchResult.Matched);
    assert(plan.prefix_actions[selected.prefix_action_start] == action);
    assert(selected.raw_suffix_start == suffix);
    result.push(selected.route_id);
    result.push(selected.prefix_action_start);
    result.push(selected.raw_suffix_start);
}

fn dispatch_chain() -> u8[>..] {
    return dispatch_actions([ChainAction.Decline, ChainAction.Accept], false);
}

fn dispatch_exhaustion() -> u8[>..] {
    return dispatch_actions([ChainAction.Decline, ChainAction.DeclineAgain], true);
}

fn dispatch_actions(actions: ChainAction[:], exhausting: bool) -> u8[>..] {
    var entries: silly::RouteEntry<ChainAction>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<ChainAction> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/", [ChainAction.Parent]);
    router.prefix("/shop", actions);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let selected = silly::match_route(plan, "GET", "/shop/icons?size=small");
    assert(selected.result == silly::RouteMatchResult.Matched);
    return run_chain_dispatch(plan, selected, exhausting);
}

fn run_chain_dispatch(plan: silly::RoutePlan<ChainAction>, selected: silly::RouteMatch,
    exhausting: bool) -> u8[>..] {
    let action_count = plan.entries[selected.route_id].prefix_action_count;
    let request = silly::Request {
        method: "GET",
        target: "/shop/icons?size=small",
        ..
    };
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
    var app = ChainApp {
    };
    var completion = silly::CompletionData {
    };
    var context = ChainContext {
        request: request,
        response: response,
        app: app,
        audit: completion,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, context, chain_handler, chain_cleanup);
    assert(app.cleanups == 1);
    if exhausting {
        assert(app.calls == [ChainAction.Decline, ChainAction.DeclineAgain]);
        assert(response.status == 404);
        assert(completion.prefix_action_id == -1);
        assert(completion.selection == silly::CompletionSelection.NotFound);
    } else {
        assert(app.calls == [ChainAction.Decline, ChainAction.Accept]);
        assert(response.status == 200);
        assert(response.output == "accepted");
        assert(completion.prefix_action_id == plan.entries[selected.route_id].prefix_action_start + app.calls.len - 1);
        assert(completion.selection == silly::CompletionSelection.Matched);
    }
    return cursor_trace(action_count, selected.route_id, exhausting);
}

fn cursor_trace(action_count: i64, selected_route: i64, exhausting: bool) -> u8[>..] {
    var trace: u8[>..] = [];
    append_cursor_row(trace, "init", str("[1,", action_count, ",", selected_route, "]"), CursorProjection {
            action_count: action_count,
            matched_prefix: selected_route,
            ..
        });
    append_cursor_row(trace, "ready", "{\"name\":\"ready\",\"args\":[1]}", CursorProjection {
            phase: 1,
            action_count: action_count,
            matched_prefix: selected_route,
            ..
        });
    append_cursor_row(trace, "decline", "{\"name\":\"decline\",\"args\":[1]}", CursorProjection {
            phase: 1,
            cursor: 1,
            action_count: action_count,
            matched_prefix: selected_route,
            attempts: 1,
        });
    if exhausting {
        append_cursor_row(trace, "decline", "{\"name\":\"decline\",\"args\":[1]}", CursorProjection {
                phase: 3,
                cursor: 2,
                action_count: action_count,
                matched_prefix: selected_route,
                attempts: 2,
            });
    } else {
        append_cursor_row(trace, "accept", "{\"name\":\"accept\",\"args\":[1]}", CursorProjection {
                phase: 2,
                cursor: 1,
                action_count: action_count,
                matched_prefix: selected_route,
                attempts: 2,
            });
    }
    return trace;
}

fn append_cursor_row(trace: u8[>..]&, label: u8[:], action: u8[:], projection: CursorProjection) {
    format(trace, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"phase\":",
        projection.phase, ",\"cursor\":", projection.cursor, ",\"action_count\":", projection.action_count,
        ",\"generation\":1,\"matched_prefix\":", projection.matched_prefix, ",\"attempts\":",
        projection.attempts, "}}\n");
}

fn chain_handler(context: ChainContext&, action: ChainAction) {
    context.app.calls.push(action);
    match action {
        Decline => {
            context.decline();
            assert(false);
        },
        DeclineAgain => {
            context.decline();
        },
        Accept => {
            context.text(200, "accepted");
        },
        Parent => {
            assert(false);
        },
    }
}

fn chain_cleanup(app: ChainApp&, outcome: silly::HandlerOutcome) {
    app.cleanups += 1;
}
