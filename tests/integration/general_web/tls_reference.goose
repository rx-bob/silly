// The independent client supplies a nonblocking loopback listener and a wake socket.
namespace tls_reference;

import quill from "../../../vendors/quill";
import silly from "../../../";
import tls from "../../../tls";

import os;
import std;

import.general_web_handlers;
import.general_web_steps;

extern fn tls_duplex_provider(provider: i64) -> i64;

extern fn tls_duplex_retried() -> i32;

fn descriptor(number: const u8[:]) -> silly_transport::Descriptor {
    var fd: i32 = 0;
    for digit in number {
        assert(digit >= '0');
        assert(digit <= '9');
        fd = fd * 10 + (digit - '0');
    }
    return silly_transport::Descriptor {
        fd: fd
    };
}

fn::main() {
    let argv = args();
    assert(argv.len == 5);
    var context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    qlimit<general_web::Acquired>(16);
    qlimit<general_web::Released>(16);
    qlimit<general_web::Started>(1);
    qlimit<general_web::Waiting>(1);
    var app = general_web::App {
        executor: silly::FileExecutor {
            ..
        },
        root: silly::FileRoot {
            ..
        },
        ..
    };
    var entries: silly::RouteEntry<general_web::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<general_web::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    general_web::routes(router, app);
    let plan = silly::prepare(router);
    let provider = tls_reference::tls_duplex_provider(silly_tls::dispatch());
    let options = silly::ServerOptions {
        tls_provider: provider,
        tls_context: context.handle,
        handshakes_max: 2,
        handshake_timeout_ms: 1500,
        work_bytes_per_turn: 31,
        ..
    };
    let result = silly::run_prepared_stream_server<general_web::Route, general_web::App, general_web::State>(
        options, tls_reference::descriptor(argv[3]), tls_reference::descriptor(argv[4]), plan, app,
        general_web::handle, general_web::step, general_web::lifecycle);
    silly_tls::free_context(context);
    assert(result.ok);
    assert(app.stopped);
    for index in 16 {
        let acquired, present = qpoll<general_web::Acquired>();
        if !present {
            break;
        }
        var peer = silly_transport::Descriptor {
            fd: acquired.peer
        };
        silly_transport::close(peer);
        let released, done = qpoll<general_web::Released>();
        assert(done);
        assert(released.route == acquired.route);
    }
    let extra, duplicate = qpoll<general_web::Released>();
    assert(!duplicate);
    assert(tls_reference::tls_duplex_retried() != 0);
}
