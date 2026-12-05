// Standalone buffered HTTPS server used by tls_buffered_fixture.rb.
namespace tls_close_fixture;

import quill from "../../vendors/quill";
import silly from "../../";
import tls from "../../tls";

import os;
import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;
fn handler(state: silly::NoState&, ctx: Context&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, ctx.request.target) == silly::ResponseError.None);
    match ctx.request.body_state {
        Buffered body => {
            assert(silly::append_body(ctx.response, body.bytes) == silly::ResponseError.None);
        },
        _ => {
        },
    }
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn observer(state: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
    match event {
        TransferFinished done => {
            if done.completion.transfer == silly::TransferOutcome.Delivered {
                print("delivered");
            }
            if done.completion.transfer == silly::TransferOutcome.Cancelled {
                print("cancelled");
            }
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

fn::main() {
    let argv = args();
    assert(argv.len == 4);
    var port: i32 = 0;
    for digit in argv[3] {
        assert(digit >= '0');
        assert(digit <= '9');
        port = port * 10 + (digit - '0');
    }
    var context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    let options = silly::ServerOptions {
        tls_provider: silly_tls::dispatch(),
        tls_context: context.handle,
        port: port,
        handshakes_max: 2,
        ..
    };
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var state = silly::NoState {
    };
    let wake = silly_transport::Descriptor {
        fd: 0
    };
    let result = silly::run_server_state_with_observer(options, listener.descriptor, wake, state,
        silly::default_response_error, tls_close_fixture::handler, tls_close_fixture::observer);
    silly_tls::free_context(context);
    assert(result.ok);
}
