namespace tls_reference;

import fixtures from "../fixtures";
import general from "../general";
import quill from "../../../../vendors/quill";
import silly from "../../../..";
import test_helpers from "../../../support/shared";
import tls from "../../../../packages/tls";

import os;
import std;

import tls.hosts.tls_hosts;
import tls.tls;

extern fn tls_duplex_provider(provider: i64) -> i64;

extern fn tls_duplex_retried() -> i32;

struct AuthCertificateFiles {
    api_chain: const u8[:],
    api_key: const u8[:],
    web_chain: const u8[:],
    web_key: const u8[:],
    ca_file: const u8[:],
}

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

fn inadmissible() -> silly_tls::Policy {
    var policy = tls_reference::pinned();
    policy.max_version = silly_tls::VersionBound.Tls12;
    return policy;
}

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

fn tls13_bounds() -> silly_tls::Policy {
    return silly_tls::Policy {
        min_version: silly_tls::VersionBound.Tls13,
        max_version: silly_tls::VersionBound.Tls13,
        ..
    };
}

fn pin(chain: const u8[:], key: const u8[:]) -> silly_tls::Context {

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

fn auth_routes(router: silly::Router<general_web::Route>&, app: general_web::App&) {
    router.host("web") {
        web =>
        web.alias("web.service.silly.test");
        web.get("/", general_web::Route.Page);
        web.get("/download", general_web::Route.Download);
    };
    router.host("api") {
        api =>
        api.alias("api.service.silly.test");
        api.get("/service", general_web::Route.Page);
        api.get("/download", general_web::Route.Download);
    };
}

fn build_auth_context(plan: silly::RoutePlan<general_web::Route>,
    files: AuthCertificateFiles) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: files.api_chain,
            key: files.api_key,
        },
        silly_tls::Certificate {
            chain: files.web_chain,
            key: files.web_key,
        },
    ];
    let certificates = silly_tls::Certificates {
        credentials: credentials,
        default: 1,
    };
    let identities: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity {
            listener_id: 0,
            scope: "api",
            certificate: 0,
            client_auth: silly_tls::ClientAuth.Require {
                ca_file: files.ca_file,
            },
        },
        silly_tls::HostIdentity {
            listener_id: 0,
            scope: "web",
            certificate: 1,
            client_auth: silly_tls::ClientAuth.Disabled,
        },
    ];
    let declarations: silly::HostDeclaration[2] = [
        silly::HostDeclaration {
            listener_id: 0,
            scope: "api",
            authority: "api.service.silly.test",
        },
        silly::HostDeclaration {
            listener_id: 0,
            scope: "web",
            authority: "web.service.silly.test",
        },
    ];
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certificates,
            declarations: declarations,
            identities: identities,
            registry: silly::host_scope_registry(plan),
            listener_id: 0,
            local_port: -1,
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn serve_auth(listener: const u8[:], wake: const u8[:], files: AuthCertificateFiles) {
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
    tls_reference::auth_routes(router, app);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let context = tls_reference::build_auth_context(plan, files);
    let options = silly::ServerOptions {
        tls_provider: tls_reference::tls_duplex_provider(silly_tls::dispatch()),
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
    silly_tls::free_context(context);
    for index in 16 {
        let acquired, present = qpoll<general_web::Acquired>();
        if !present {
            break;
        }
        var peer = silly_transport::Descriptor {
            fd: acquired.peer,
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
    assert(argv.len == 5 || argv.len == 6 || argv.len == 7 || argv.len == 9);
    let mode = if argv.len >= 6 {
        argv[5]
    } else {
        "default"
    };
    if mode == "reject" {
        tls_reference::reject(argv[1], argv[2], tls_reference::inadmissible());
        return;
    }
    if mode == "auth" {
        tls_reference::serve_auth(argv[3], argv[4], tls_reference::AuthCertificateFiles {
                api_chain: argv[1],
                api_key: argv[2],
                web_chain: argv[7],
                web_key: argv[8],
                ca_file: argv[6],
            });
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
