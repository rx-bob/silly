namespace header_rewrite_cost_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

fn disabled(router: silly::Router<i64>&) {
    router.get("/plain", 0);
}

fn enabled(router: silly::Router<i64>&) {
    disabled(router);
    router.scope("/active") {
        active =>
        active.rewrite_header(silly::HeaderRewrite.Add, "X-Rewrite", "yes");
        active.get("/info", 0);
    };
    router.scope("/early-only") {
        early =>
        early.rewrite_header(silly::HeaderRewrite.Add, "X-Rewrite", "early", silly::HeaderRewritePhase.Early);
        early.get("/info", 0);
    };
    router.scope("/unrelated") {
        sibling =>
        sibling.rewrite_header(silly::HeaderRewrite.Add, "X-Other", "sibling");
        sibling.get("/info", 0);
    };
}

fn handle(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: i64) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::add_header(ctx.response, "X-App", "ordinary") == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn port(value: u8[:]) -> i32 {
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
    assert(argv.len == 3);
    let options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
            ..
        },
        port: header_rewrite_cost_fixture::port(argv[1]),
        ..
    };
    let result = if argv[2] == "enabled" {
        silly::serve<i64>(options, header_rewrite_cost_fixture::enabled, header_rewrite_cost_fixture::handle)
    } else {
        silly::serve<i64>(options, header_rewrite_cost_fixture::disabled, header_rewrite_cost_fixture::handle)
    };
    assert(result.ok);
}
