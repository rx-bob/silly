namespace ordered_prefix_pending_subject;

import silly from "../../../../";

import std;

extern fn silly_metadata_fixture_create(output: u8[:]) -> i64;

extern fn silly_metadata_fixture_remove() -> i32;

enum Attempt {
    Files,
    Page,
}

enum Case {
    Hit,
    Miss,
    Cancel,
}

struct App {
    mount: silly::FileMount,
    calls: Attempt[..2] = [],
}

struct Cursor {
    phase: i64,
    index: i64 = 0,
    attempts: i64 = 0,
    prefix_id: i64,
}

type Context = silly::Context<App, silly::StaticTransfer>;

fn handle(ctx: Context&, action: Attempt) {
    ctx.app.calls.push(action);
    match action {
        Files => {
            silly::try_static_mount(ctx, ctx.app.mount);
        },
        Page => {
            assert(ctx.request.target == "/assets/absent.txt?size=small");
            ctx.text(200, "fallback");
        },
    }
}

fn pending_trace() -> u8[>..] {
    var path: u8[128] = [0; 128];
    let length = silly_metadata_fixture_create(path);
    assert(length > 0);
    var root = silly::open_file_root(path[..length]);
    assert(root.ok);
    var started = silly::start_file_executor();
    assert(started.ok);
    let mount = silly::FileMount {
        root: root.root,
        executor: started.executor,
        gzip: false,
        ..
    };
    var result: u8[>..] = [];
    append_case(result, mount, Case.Hit);
    append_case(result, mount, Case.Miss);
    append_case(result, mount, Case.Cancel);
    assert(silly::stop_file_executor(started.executor).ok);
    finish_executor(started.executor);
    assert(silly::close_file_root(root.root).ok);
    assert(silly_metadata_fixture_remove() == 0);
    return result;
}

fn append_case(trace: u8[>..]&, mount: silly::FileMount, scenario: Case) {
    var entries: silly::RouteEntry<Attempt>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Attempt> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/assets", [Attempt.Files, Attempt.Page]);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let request = silly::Request {
        method: "GET",
        target: if scenario == Case.Miss {
            "/assets/absent.txt?size=small"
        } else {
            "/assets/index.html"
        },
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
    var slot = silly::StreamSlot<silly::StaticTransfer> {
    };
    var app = App {
        mount: mount,
        ..
    };
    var completion = silly::CompletionData {
    };
    var ctx = Context {
        request: request,
        response: response,
        app: app,
        stream_start: slot.start,
        audit: completion,
        ..
    };
    silly::dispatch_route(plan, ctx, handle);
    slot.prefix_generation = 1;
    slot.prefix_request_generation = 1;
    observe_pending(trace, slot, ctx, completion.route_id);
    complete_case(trace, plan, slot, ctx, scenario);
}

fn complete_case(trace: u8[>..]&, plan: silly::RoutePlan<Attempt>&,
    slot: silly::StreamSlot<silly::StaticTransfer>&, ctx: Context&, scenario: Case) {
    let completion = ctx.audit;
    assert(completion);
    if scenario == Case.Cancel {
        silly::cancel_stream_slot(slot, silly::static_file_step);
        assert(!slot.start.prefix_pending);
        assert(slot.start.prefix_file.token == 0);
        assert(ctx.app.calls == [Attempt.Files]);
        assert(ctx.response.phase == silly::ResponsePhase.Empty);
        row(trace, "cancel", "{\"name\":\"cancel\",\"args\":[]}", Cursor {
                phase: 5,
                prefix_id: completion.route_id,
                ..
            });
        return;
    }
    wait_file(slot.start.prefix_file);
    slot.start.prefix_resume = true;
    assert(slot.start.prefix_pending);
    row(trace, "ready", "{\"name\":\"ready\",\"args\":[1]}", Cursor {
            phase: 1,
            prefix_id: completion.route_id,
            ..
        });
    silly::dispatch_route(plan, ctx, handle);
    observe_terminal(trace, slot, ctx, scenario, completion);
    silly::cancel_stream_slot(slot, silly::static_file_step);
}

fn observe_pending(trace: u8[>..]&, slot: silly::StreamSlot<silly::StaticTransfer>&, ctx: Context&, prefix_id: i64) {
    assert(slot.start.prefix_pending);
    assert(slot.start.prefix_file.token > 0);
    assert(slot.start.prefix_action == 0);
    assert(ctx.app.calls == [Attempt.Files]);
    assert(ctx.response.phase == silly::ResponsePhase.Empty);
    let state = Cursor {
        phase: 0,
        index: slot.start.prefix_action,
        prefix_id: prefix_id,
        ..
    };
    row(trace, "init", str("[1,2,", prefix_id, "]"), state);
    // The executor may already have completed, but the owner has not resumed it.
    // Waiting never invokes an action or modifies the response.
    row(trace, "wait", "{\"name\":\"wait\",\"args\":[]}", state);
    assert(silly::prefix_lookup_current(slot, 1, 1));
    assert(!silly::prefix_lookup_current(slot, 1, 2));
    assert(ctx.app.calls == [Attempt.Files]);
    assert(ctx.response.phase == silly::ResponsePhase.Empty);
    row(trace, "stale", "{\"name\":\"stale_ready\",\"args\":[2]}", state);
}

fn observe_terminal(trace: u8[>..]&, slot: silly::StreamSlot<silly::StaticTransfer>&, ctx: Context&,
    scenario: Case, completion: silly::CompletionData) {
    assert(!slot.start.prefix_pending);
    assert(slot.start.prefix_file.token == 0);
    assert(ctx.response.phase == silly::ResponsePhase.Prepared);
    if scenario == Case.Hit {
        assert(ctx.app.calls == [Attempt.Files]);
        assert(slot.start.selected);
        assert(ctx.response.mode == silly::ResponseBodyMode.Stream);
        row(trace, "hit-accept", "{\"name\":\"accept\",\"args\":[1]}",
            Cursor {
                phase: 2,
                index: completion.prefix_action_id,
                attempts: ctx.app.calls.len,
                prefix_id: completion.route_id
            });
    } else {
        assert(ctx.app.calls == [Attempt.Files, Attempt.Page]);
        assert(!slot.start.selected);
        assert(ctx.response.output == "fallback");
        row(trace, "miss-decline", "{\"name\":\"decline\",\"args\":[1]}",
            Cursor {
                phase: 1,
                index: completion.prefix_action_id,
                attempts: ctx.app.calls.len - 1,
                prefix_id: completion.route_id
            });
        row(trace, "miss-accept", "{\"name\":\"accept\",\"args\":[1]}",
            Cursor {
                phase: 2,
                index: completion.prefix_action_id,
                attempts: ctx.app.calls.len,
                prefix_id: completion.route_id
            });
    }
}

fn row(trace: u8[>..]&, label: u8[:], action: u8[:], state: Cursor) {
    format(trace, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"phase\":", state.phase,
        ",\"cursor\":", state.index, ",\"action_count\":2,\"generation\":1,\"matched_prefix\":",
        state.prefix_id, ",\"attempts\":", state.attempts, "}}\n");
}

fn pause() {
    const fds: i32[1] = [-1];
    const interests: i32[1] = [0];
    var events: i32[1] = [0];
    silly_transport::poll(fds, interests, events, 1);
}

fn wait_file(file: silly::OwnedFile) {
    for attempt in 10000 {
        if silly::file_status(file).status != silly::FileStatus.Pending {
            return;
        }
        pause();
    }
    abort("file executor did not complete");
}

fn finish_executor(executor: silly::FileExecutor&) {
    for attempt in 10000 {
        let finished = silly::finish_file_executor(executor);
        assert(finished.error == 0);
        if finished.complete {
            return;
        }
        pause();
    }
    abort("file executor did not finish");
}
