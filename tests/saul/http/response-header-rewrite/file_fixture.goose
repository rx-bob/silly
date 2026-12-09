namespace header_rewrite_file_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

struct App {
    root: silly::FileRoot,
    executor: silly::FileExecutor,
}

fn define(router: silly::Router<i64>&, app: App&) {
    router.rewrite_header(silly::HeaderRewrite.Add, "X-File-Rewrite", "once");
    router.prefix("/", [1]);
    router.scope("/special.txt") {
        special =>
        special.rewrite_header(silly::HeaderRewrite.Set, "X-File-Mode", "special");
        special.rewrite_header(silly::HeaderRewrite.Add, "X-File-Early", "once", silly::HeaderRewritePhase.Early);
        special.get("", 1);
    };
}

fn handle(ctx: silly::Context<App, silly::StaticTransfer> & , route: i64) {
    assert(silly::static_mount_response(ctx, silly::FileMount {
            executor: ctx.app.executor,
            root: ctx.app.root,
            directory_policy: silly::DirectoryPolicy.List,
            pending_bytes_max: 7,
            ..
        }) == silly::ResponseError.None);
}

fn step(transfer: silly::StaticTransfer&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    return silly::static_file_step(transfer, event, out);
}

fn lifecycle(app: App&, event: silly::Lifecycle<i64>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn parse_port(value: u8[:]) -> i32 {
    var port: i32 = 0;
    for digit in value {
        assert(digit >= '0');
        assert(digit <= '9');
        port = port * 10 + (digit - '0');
    }
    assert(port > 0);
    assert(port < 65536);
    return port;
}

fn::main() {
    let argv = args();
    assert(argv.len == 3 || argv.len == 4);
    let root = silly::open_file_root(argv[2]);
    assert(root.ok);
    let pool = silly::start_file_executor(silly::FileExecutorOptions {
            workers: 2,
            capacity: 4,
            chunk_bytes: 7,
            ..
        });
    assert(pool.ok);
    var app = header_rewrite_file_fixture::App {
        root: root.root,
        executor: pool.executor
    };
    let policy = if argv.len == 4 && argv[3] == "all" {
        silly::SendInformational.All
    } else if argv.len == 4 && argv[3] == "none" {
        silly::SendInformational.None
    } else {
        silly::SendInformational.ExceptH1
    };
    let result = silly::serve<i64, header_rewrite_file_fixture::App, silly::StaticTransfer>(silly::ServerOptions {
            send_informational: policy,
            protocols: silly::ListenerProtocols.Http1AndHttp2 {
                limits: silly::Http2Limits {
                    max_streams: 4,
                    ..
                },
                ..
            },
            port: header_rewrite_file_fixture::parse_port(argv[1]),
            work_bytes_per_turn: 24,
            ..
        }, app, header_rewrite_file_fixture::define, header_rewrite_file_fixture::handle,
        header_rewrite_file_fixture::step, header_rewrite_file_fixture::lifecycle);
    assert(result.ok);
}
