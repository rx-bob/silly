// The independent client supplies a nonblocking loopback listener and a wake socket.
// An optional fifth argument selects a startup mode. `policy` prepares a TLS
// 1.3-only context pinned to one suite and one group through the public policy
// call, and `reject` prepares an inadmissible policy and reports its diagnostic
// instead of serving. The existing four-argument invocation keeps the provider
// defaults, so every harness that only passes a listener still works.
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

// The numeric policy field code, so the harness compares the same integers the
// native fixture reports.
fn field_code(field: silly_tls::PolicyField) -> i64 {
    if field == silly_tls::PolicyField.Credential {
        return 1;
    } else if field == silly_tls::PolicyField.Version {
        return 2;
    } else if field == silly_tls::PolicyField.Ciphers {
        return 3;
    } else if field == silly_tls::PolicyField.Groups {
        return 4;
    } else if field == silly_tls::PolicyField.Preference {
        return 5;
    } else if field == silly_tls::PolicyField.Internal {
        return 6;
    } else {
        return 0;
    };
}

// The pinned policy this route documents: TLS 1.3 only, one suite and one group.
// Every dimension these bounds expose is supplied, so the provider applies exactly
// these; the TLS 1.2 suite list stays inherited and the TLS 1.3-only bounds
// exclude it.
fn pinned() -> silly_tls::Policy {
    return silly_tls::Policy {
        min_version: silly_tls::VersionBound.Tls13,
        max_version: silly_tls::VersionBound.Tls13,
        ciphers13: "TLS_AES_128_GCM_SHA256",
        ciphers13_supplied: true,
        groups: "X25519",
        groups_supplied: true
    };
}

// One coordinate of the pinned tuple is inadmissible: a TLS 1.3 floor above a TLS
// 1.2 ceiling. Nothing else changes, so the diagnostic can only be the version.
fn inadmissible() -> silly_tls::Policy {
    var policy = tls_reference::pinned();
    policy.max_version = silly_tls::VersionBound.Tls12;
    return policy;
}

// Report a rejected policy and stop before the listener is used at all. The
// harness owns the listener descriptor, so pre-bind rejection is proved in the
// native fixture and this path proves the pre-serving rejection of the public
// call.
fn reject(chain: const u8[:], key: const u8[:], policy: silly_tls::Policy) {
    let context, error = silly_tls::prepare_with_policy(chain, key, policy);
    if context.handle != 0 {
        print("policy-error none -1");
        silly_tls::free_context(context);
        print("policy not served");
        exit(3);
    }
    print("policy-error ", tls_reference::field_code(error.field), " ", error.index);
    print("policy not served");
    exit(1);
}

// The bare TLS 1.3 bounds the capability probe prepares: no list and no
// preference are supplied, so only the version dimension can be at fault.
fn tls13_bounds() -> silly_tls::Policy {
    return silly_tls::Policy {
        min_version: silly_tls::VersionBound.Tls13,
        max_version: silly_tls::VersionBound.Tls13,
        ..
    };
}

// Prepare the pinned context and report the neutral diagnostic, so the harness can
// assert that the accepted result carries field None and index -1.
fn pin(chain: const u8[:], key: const u8[:]) -> silly_tls::Context {
    // Probe the bare bounds first: a version diagnostic is the only answer that
    // means this build cannot serve TLS 1.3 at all. Any other failure is a real
    // startup defect and is reported as one, so the harness cannot turn it into a
    // skip.
    let probe, probe_error = silly_tls::prepare_with_policy(chain, key, tls_reference::tls13_bounds());
    if probe.handle == 0 {
        let code = tls_reference::field_code(probe_error.field);
        if probe_error.field == silly_tls::PolicyField.Version {
            print("policy unsupported ", code, " ", probe_error.index);
        } else {
            print("policy-error ", code, " ", probe_error.index);
        }
        print("policy not served");
        exit(1);
    }
    silly_tls::free_context(probe);
    let context, error = silly_tls::prepare_with_policy(chain, key, tls_reference::pinned());
    if context.handle == 0 {
        print("policy-error ", tls_reference::field_code(error.field), " ", error.index);
        print("policy not served");
        exit(1);
    }
    assert(error.field == silly_tls::PolicyField.None);
    assert(error.index == -1);
    print("policy accepted");
    return context;
}

// Serve the prepared routes on the caller's listener until the harness writes its
// wake byte. The context is borrowed: the caller keeps it alive across the run and
// releases it afterwards.
fn serve(listener: const u8[:], wake: const u8[:], context: silly_tls::Context) {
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
        options, tls_reference::descriptor(listener), tls_reference::descriptor(wake), plan, app,
        general_web::handle, general_web::step, general_web::lifecycle);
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
}

fn::main() {
    let argv = args();
    assert(argv.len == 5 || argv.len == 6);
    let mode = if argv.len == 6 {
        argv[5]
    } else {
        "default"
    };
    if mode == "reject" {
        tls_reference::reject(argv[1], argv[2], tls_reference::inadmissible());
        return;
    }
    if mode != "default" && mode != "policy" {
        print("reference mode ", mode, " is not default, policy or reject");
        exit(2);
    }
    var context = if mode == "policy" {
        tls_reference::pin(argv[1], argv[2])
    } else {
        silly_tls::prepare(argv[1], argv[2])
    };
    assert(context.handle != 0);
    tls_reference::serve(argv[3], argv[4], context);
    silly_tls::free_context(context);
}
