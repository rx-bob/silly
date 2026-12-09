namespace ocsp_provider_fixture;

import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import tls.ocsp;
import tls.tls;

type Context = silly::Context<silly::NoState, silly::NoStream>;

extern fn ocsp_fixture_callback_installed(context: i64) -> i64;

fn parse_i32(text: const u8[:]) -> i32 {
    var value: i32 = 0;
    for digit in text {
        assert(digit >= '0');
        assert(digit <= '9');
        value = value * 10 + (digit - '0');
    }
    return value;
}

fn handler(state: silly::NoState&, ctx: Context&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, ctx.request.target) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn read_response(path: const u8[:]) -> u8[>..] {
    var bytes: u8[>..] = [];
    let count = read_file(path, 0, 65536, bytes);
    assert(count > 0);
    assert(count <= 65536);
    return bytes;
}

fn publish(member: i64, path: const u8[:]) {
    let bytes = read_response(path);
    var state = silly_tls::OcspPublicationState {
        enabled: true,
        revision: 1,
    };
    let result = silly_tls::ocsp_submit(member, bytes, silly_tls::silly_tls_ocsp_now(), state);
    assert(result.outcome == silly_tls::OcspOutcome.Accepted);
}

fn prepare_context(rsa_chain: const u8[:], rsa_key: const u8[:],
    ec_chain: const u8[:], ec_key: const u8[:], sibling_chain: const u8[:],
    sibling_key: const u8[:]) -> silly_tls::Context {
    var pairs: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: ec_chain,
            key: ec_key,
        }];
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: rsa_chain,
            key: rsa_key,
            alternate_pairs: pairs,
        },
        silly_tls::Certificate {
            chain: sibling_chain,
            key: sibling_key,
        },
    ];
    var bindings: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "example.test",
            certificate: 0
        },
        silly_tls::Binding {
            name: "sibling.example.test",
            certificate: 1
        },
    ];
    let certificates = silly_tls::Certificates {
        credentials: credentials,
        bindings: bindings,
        default: 1,
    };
    let context, error = silly_tls::prepare_certificates(certificates, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn prepare_status(context: silly_tls::Context, mode: const u8[:], rsa_response: const u8[:],
    ec_response: const u8[:], sibling_response: const u8[:]) {
    var flags: i64[2] = [0, 0];
    if mode != "disabled" {
        flags[0] = 2;
    }
    if mode == "enabled" {
        flags[1] = 2;
    }
    let count = if mode == "enabled" {
        silly_tls::silly_tls_ocsp_context_prepare(context.handle, 1)
    } else {
        silly_tls::silly_tls_ocsp_context_prepare_policies(context.handle, flags)
    };
    if mode == "disabled" {
        assert(count == 0);
        assert(ocsp_fixture_callback_installed(context.handle) == 0);
        return;
    }
    if mode == "mixed" {
        assert(ocsp_fixture_callback_installed(context.handle) == 0);
    } else {
        assert(ocsp_fixture_callback_installed(context.handle) == 1);
    }
    assert(count == (if mode == "mixed" {
            2
        } else {
            3
        }));
    let rsa = silly_tls::silly_tls_ocsp_context_member(context.handle, 0);
    let ecdsa = silly_tls::silly_tls_ocsp_context_member(context.handle, 1);
    let sibling = silly_tls::silly_tls_ocsp_context_member(context.handle, 2);
    assert(rsa != 0);
    assert(ecdsa != 0);
    assert(silly_tls::silly_tls_ocsp_member_slot(rsa) == 0);
    assert(silly_tls::silly_tls_ocsp_member_slot(ecdsa) == 0);
    ocsp_provider_fixture::publish(rsa, rsa_response);
    ocsp_provider_fixture::publish(ecdsa, ec_response);
    if mode == "enabled" {
        assert(sibling != 0);
        assert(silly_tls::silly_tls_ocsp_member_slot(sibling) == 1);
        ocsp_provider_fixture::publish(sibling, sibling_response);
    } else {
        assert(sibling == 0);
    }
}

fn serve(context: silly_tls::Context, port: i32) {
    let options = silly::ServerOptions {
        tls_provider: silly_tls::dispatch(),
        tls_context: context.handle,
        port: port,
        handshakes_max: 8,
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
        ocsp_provider_fixture::handler);
    silly_transport::close(wake.writer);
    assert(result.ok);
}

fn::main() {
    let argv = args();
    assert(argv.len == 12);
    let port = ocsp_provider_fixture::parse_i32(argv[10]);
    var context = ocsp_provider_fixture::prepare_context(argv[1], argv[2], argv[3], argv[4],
        argv[5], argv[6]);
    ocsp_provider_fixture::prepare_status(context, argv[11], argv[7], argv[8], argv[9]);
    ocsp_provider_fixture::serve(context, port);
    silly_tls::free_context(context);
}
