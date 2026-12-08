namespace prefix_cost_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

enum Action {
    Parent,
    Accept,
    Decline,
}

struct App {
    calls: i64 = 0,
    cleanups: i64 = 0,
    expected: const u8[:] = "",
}

fn handle(ctx: silly::Context<App, silly::NoStream> & , action: Action) {
    ctx.app.calls += 1;
    assert(ctx.request.target == ctx.app.expected);
    match action {
        Parent => {
            assert(false);
        },
        Accept => {
            ctx.text(200, "ok");
        },
        Decline => {
            ctx.decline();
        },
    }
}

fn cleanup(app: App&, outcome: silly::HandlerOutcome) {
    app.cleanups += 1;
}

fn one(plan: silly::RoutePlan<Action>&, target: u8[:], exhaust: bool) -> i64 {
    let selected = silly::match_route(plan, "GET", target);
    assert(selected.result == silly::RouteMatchResult.Matched);
    assert(selected.route_id == (if exhaust {
            2
        } else {
            1
        }));
    let request = silly::Request {
        route_id: selected.route_id,
        raw_suffix_start: selected.raw_suffix_start,
        method: "GET",
        target: target,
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
    var app = App {
        expected: target,
        ..
    };
    var ctx = silly::Context<App, silly::NoStream> {
        request: request,
        response: response,
        app: app,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, ctx, handle, cleanup);
    assert(app.cleanups == 1);
    assert(app.calls == (if exhaust {
            2
        } else {
            1
        }));
    assert(response.status == (if exhaust {
            404
        } else {
            200
        }));
    assert(response.phase == silly::ResponsePhase.Prepared);
    return app.calls;
}

fn run() {
    var entries: silly::RouteEntry<Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/", [Action.Parent]);
    router.prefix("/shop", [Action.Accept]);
    router.prefix("/shop/empty", [Action.Decline, Action.Decline]);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var canonical = 0;
    var rewritten = 0;
    for sample in 16 {
        canonical += one(plan, "/shop/icons", false);
        canonical += one(plan, "/shop/empty", true);
        rewritten += one(plan, "/shop/./icons", false);
        rewritten += one(plan, "/shop/old/../empty", true);
    }
    assert(canonical == 48);
    assert(rewritten == 48);
    print("32 canonical requests: 48 callbacks, 32 cleanups");
    print("32 rewritten requests: 48 callbacks, 32 cleanups");
}

fn::main() {
    prefix_cost_test::run();
}
