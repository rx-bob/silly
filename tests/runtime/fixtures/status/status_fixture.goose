namespace status_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

enum Route {
    Home,
    Status,
    Guarded
}

fn initialize(seed: i64, owner: silly::Owner) -> i64 {
    return owner.id;
}

fn define(router: silly::Router<Route>&, state: i64&) {
    var test: u8[>..] = [];
    env("SILLY_STATUS_UNION", test);
    router.host("site") {
        site =>
        site.post("/work/:id", Route.Home);
        site.get("/", Route.Home);
        site.get("/owner", Route.Home);
        site.get("/stall", Route.Home);
        site.get("/app-error", Route.Home);
    };
    router.host("admin") {
        admin =>
        admin.cors(silly::CorsPolicy {
                origin: "*", ..
            });
        if test != "1" || state == 0 {
            admin.status("/server-status", Route.Status, silly::StatusOptions {
                    duration_stats: test == "1",
                    ..
                });
        }
        admin.scope("/ops") {
            ops =>
            if test != "1" {
                ops.status("/guarded", Route.Guarded, silly::StatusOptions {
                        modules: silly::STATUS_MAIN | silly::STATUS_SSL,
                        ..
                    });
            }
        };
    };
    router.bind_default_host(0, "site");
    router.bind_default_host(1, "admin");
}

fn handle(ctx: silly::Context<i64, silly::NoStream> & , route: Route) {
    if route == Route.Home {
        if ctx.request.target == "/app-error" {
            ctx.text(500, "application error");
            return;
        }
        if ctx.request.target == "/owner" {
            ctx.text(200, str(ctx.app));
            return;
        }
        if ctx.request.target == "/stall" && ctx.app == 1 {
            sleep_ms(2400);
        }
        ctx.text(200, "home");
        return;
    }
    if route == Route.Guarded && ctx.header("Authorization").value != "Bearer fixture" {
        ctx.text(403, "denied");
        return;
    }
    assert(ctx.serve_status() == silly::ResponseError.None);
}

fn lifecycle(app: i64&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<Route>(start, seed, initialize, define, handle, lifecycle);
}

fn::main() {
    var site = silly_transport::listen("127.0.0.1", 0, 16);
    var admin = silly_transport::listen("127.0.0.1", 0, 16);
    let wake = silly_transport::wake_pair();
    assert(site.status == silly_transport::IoStatus.Ready);
    assert(admin.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let site_port = silly_transport::local_port(site.descriptor).count;
    let admin_port = silly_transport::local_port(admin.descriptor).count;
    print(str(site_port, " ", admin_port));
    flush_stdout();
    var signals = silly::install_shutdown_signals();
    assert(signals.ok);
    var listeners: silly_transport::Descriptor[2] = [site.descriptor, admin.descriptor];
    let h2 = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            max_streams: 2,
            max_running_requests: 1,
            graceful_shutdown_timeout_ms: 2000,
            ..
        },
        ..
    };
    let result = silly::run_runtime_listeners(silly::RuntimeOptions {
            listener_protocols: [h2, h2, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1],
            signal_token: signals.token,
            workers: 2,
            worker: silly::WorkerOptions {
                log_config: quill::Config {
                    level: quill::OFF,
                    ..
                },
                connections_max: 4,
                accepts_per_turn: 4,
                ..
            },
            ..
        }, listeners, wake.reader, 0, status_fixture::worker);
    silly_transport::close(wake.writer);
    assert(silly::uninstall_shutdown_signals(signals));
    assert(result.ok);
}
