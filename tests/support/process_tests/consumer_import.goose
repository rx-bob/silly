namespace consumer_import;

import quill from "../../../vendors/quill";
import silly from "../../..";

import os;
import std;

struct Application {
    state: silly::NoState,
    stream: silly::NoStream,
    value: i64,
}

enum Route {
    Read,
    Stop
}
struct State {
    wake: silly_transport::Descriptor
}

fn handle(ctx: silly::Context<State, silly::NoStream> & , route: Route) {
    if route == Route.Stop {
        silly_transport::notify(ctx.app.wake);
        return;
    }
    let id = ctx.header("X-Request-ID");
    let log = ctx.logger;
    if id.present && log {
        silly::audit_request_id(ctx, id.value);
        log.info("consumer read") {
            event => event.text("request_id", id.value);
        };
    }
    ctx.text(200, "ok");
}

fn serve(off: bool, http2: bool = false) {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var log = quill::new(quill::Config {
            format: quill::Format.Json,
            output: quill::Output.Stderr,
            async: true,
            ..
        });
    var options = silly::ServerOptions {
        log_selection: silly::ServerLog.Borrowed {
            logger: log
        },
        ..
    };
    if http2 {
        options.protocols = silly::ListenerProtocols.Http1AndHttp2 {
        };
    }
    if off {
        options.log_selection = silly::ServerLog.Configured;
        options.log_config.level = quill::OFF;
    }
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.get("/read/:id", Route.Read);
    router.get("/stop", Route.Stop);
    let plan = silly::prepare(router);
    var state = State {
        wake: wake.writer
    };
    print(silly_transport::local_port(listener.descriptor).count);
    flush_stdout();
    let result = silly::run_prepared_server(options, listener.descriptor, wake.reader, plan, state, handle);
    assert(result.ok);
    silly_transport::close(wake.writer);
    log.info("consumer closed server");
    quill::close(log);
}

fn::main() {
    let argv = args();
    if argv.len == 2 {
        consumer_import::serve(argv[1] == "--off", argv[1] == "--http2");
        return;
    }
    let app = consumer_import::Application {
        state: silly::NoState {
        },
        stream: silly::NoStream {
        },
        value: 42,
    };
    assert(app.value == 42);
    let log: silly::Logger = quill::new(quill::Config {
            format: quill::Format.Json,
            time: quill::Time.Off,
            ..
        });
    log.info("external consumer record");
    quill::close(log);
    print("silly package import passed");
}
