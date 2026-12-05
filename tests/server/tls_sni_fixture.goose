// Standalone buffered HTTPS SNI server used by tls_sni_test.py.
namespace tls_sni_fixture;

import quill from "../../vendors/quill";
import silly from "../../";
import tls from "../../tls";

import os;
import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;
fn handler(state: silly::NoState&, ctx: Context&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, ctx.request.target) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn parse_i32(text: u8[:]) -> i32 {
    var value: i32 = 0;
    for digit in text {
        assert(digit >= '0');
        assert(digit <= '9');
        value = value * 10 + (digit - '0');
    }
    return value;
}

fn parse_default(text: u8[:]) -> i64 {
    if text == "-1" {
        return -1;
    }
    return parse_i32(text);
}

fn::main() {
    let argv = args();
    assert(argv.len == 7);
    let port = tls_sni_fixture::parse_i32(argv[6]);
    let fallback = tls_sni_fixture::parse_default(argv[5]);
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: argv[1],
            key: argv[2],
        },
        silly_tls::Certificate {
            chain: argv[3],
            key: argv[4],
        },
    ];
    var bindings: silly_tls::Binding[3] = [
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 0,
        },
        silly_tls::Binding {
            name: "alt.example.com",
            certificate: 0,
        },
        silly_tls::Binding {
            name: "web.example.com",
            certificate: 1,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        bindings: bindings,
        default: fallback,
    };
    let context, error = silly_tls::prepare_certificates(certs, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    let options = silly::ServerOptions {
        tls_provider: silly_tls::dispatch(),
        tls_context: context.handle,
        port: port,
        handshakes_max: 4,
        handshake_timeout_ms: 1500,
        ..
    };
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var state = silly::NoState {
    };
    let result = silly::run_server_state(options, listener.descriptor, wake.reader, state,
        tls_sni_fixture::handler);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    assert(result.ok);
}
