namespace prefix_dispatch_test;

import quill from "../../vendors/quill";
import silly from "../..";

enum Action {
    Decline,
    SecondDecline,
    Accept,
    ExplicitMissing,
    Silent,
    Dirty,
    Failed,
    Informational,
    Parent,
}

struct App {
    calls: Action[..8] = [],
    cleanups: i64 = 0,
}
type Context = silly::Context<App, silly::NoStream>;

fn handle(ctx: Context&, action: Action) {
    ctx.app.calls.push(action);
    match action {
        Decline => {
            ctx.decline();
            assert(false);
        },
        SecondDecline => {
            ctx.decline();
        },
        Accept => {
            ctx.text(200, "accepted");
        },
        ExplicitMissing => {
            ctx.empty(404);
        },
        Silent => {
        },
        Dirty => {
            silly::begin_response(ctx.response, 200);
            ctx.decline();
        },
        Failed => {
            silly::fail_response(ctx.response, silly::ResponseError.Application);
            ctx.decline();
        },
        Informational => {
            assert(ctx.informational(102, []) == silly::InformationalResult.Accepted);
            ctx.decline();
        },
        Parent => {
            assert(false);
        },
    }
}

fn cleanup(app: App&, outcome: silly::HandlerOutcome) {
    app.cleanups += 1;
}

fn run_case(actions: Action[:], calls: Action[:], status: i32, phase: silly::ResponsePhase,
    selection: silly::CompletionSelection) {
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
    router.prefix("/shop", actions);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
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
    var app = App {
    };
    var completion = silly::CompletionData {
    };
    var interim_bytes: u8[1024] = [0; 1024];
    var interim_state = silly::InformationalOutput {
        cap: 1024,
        policy: silly::SendInformational.All,
        minor: 1,
        ..
    };
    var interim = silly::InformationalOffer {
        state: interim_state,
        bytes: interim_bytes,
        ..
    };
    var ctx = Context {
        request: request,
        response: response,
        app: app,
        informational_output: interim,
        audit: completion,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, ctx, handle, cleanup);
    assert(app.calls == calls);
    assert(app.cleanups == 1);
    assert(response.phase == phase);
    assert(response.status == status);
    assert(completion.selection == selection);
    if selection == silly::CompletionSelection.Matched {
        assert(plan.prefix_actions[completion.prefix_action_id] == calls[calls.len - 1]);
    }
}

fn run() {
    run_case([Action.Accept], [Action.Accept], 200, silly::ResponsePhase.Prepared,
        silly::CompletionSelection.Matched);
    let ordered = [Action.Decline, Action.SecondDecline, Action.Accept];
    run_case(ordered, ordered,
        200, silly::ResponsePhase.Prepared, silly::CompletionSelection.Matched);
    run_case([Action.Decline, Action.ExplicitMissing, Action.Accept], [Action.Decline, Action.ExplicitMissing],
        404, silly::ResponsePhase.Prepared, silly::CompletionSelection.Matched);
    run_case([Action.Decline, Action.SecondDecline], [Action.Decline, Action.SecondDecline],
        404, silly::ResponsePhase.Prepared, silly::CompletionSelection.NotFound);
    run_case([Action.Silent, Action.Accept], [Action.Silent], 0, silly::ResponsePhase.Empty,
        silly::CompletionSelection.Matched);
    run_case([Action.Dirty, Action.Accept], [Action.Dirty], 200, silly::ResponsePhase.Failed,
        silly::CompletionSelection.Matched);
    run_case([Action.Failed, Action.Accept], [Action.Failed], 0, silly::ResponsePhase.Failed,
        silly::CompletionSelection.Matched);
    run_case([Action.Informational, Action.Accept], [Action.Informational], 0, silly::ResponsePhase.Failed,
        silly::CompletionSelection.Matched);
}

fn::main() {
    prefix_dispatch_test::run();
}
