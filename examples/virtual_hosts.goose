namespace virtual_hosts;

import quill from "../vendors/quill";
import silly from "..";
import tls from "../packages/tls";

import std;

import silly;
import tls.hosts.tls_hosts;
import tls.tls;

enum Route {
    ApiHealth,
    ApiItem,
    WebHealth,
    WebOnly,
    AdminHealth,
    AdminStatus,
    Status,
}

struct Config {
    has_tls: bool,
}

struct DualSniCertificates {
    api_rsa_cert: u8[:],
    api_rsa_key: u8[:],
    api_ec_cert: u8[:],
    api_ec_key: u8[:],
    web_cert: u8[:],
    web_key: u8[:],
    default_index: i64,
}

const TLS_HOSTS: silly::HostDeclaration[3] = [
    silly::HostDeclaration {
        listener_id: 1,
        scope: "api",
        authority: "api.silly.test",
    },
    silly::HostDeclaration {
        listener_id: 1,
        scope: "api",
        authority: "ALT.SILLY.TEST.",
    },
    silly::HostDeclaration {
        listener_id: 1,
        scope: "web",
        authority: "web.silly.test",
    },
];

const TLS_IDENTITIES: silly_tls::HostIdentity[2] = [
    silly_tls::HostIdentity {
        listener_id: 1,
        scope: "api",
        certificate: 0,
    },
    silly_tls::HostIdentity {
        listener_id: 1,
        scope: "web",
        certificate: 1,
    },
];

struct App {
    config: Config,
}

fn init_app(seed: Config, owner: silly::Owner) -> App {
    return App {
        config: seed,
    };
}

fn define_routes(router: silly::Router<Route>&, app: App&) {
    router.host("api") {
        api =>
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            automatic_options: true,
            ..
        };
        api.get("/health", Route.ApiHealth);
        api.get("/items/:id", Route.ApiItem);
    };
    router.host("web") {
        web =>
        web.get("/health", Route.WebHealth);
        web.get("/only-web", Route.WebOnly);
    };
    router.host("admin") {
        admin =>
        admin.get("/health", Route.AdminHealth);
        admin.get("/admin/status", Route.AdminStatus);
        admin.status("/server-status", Route.Status);
    };

    router.bind_host(0, "api", "api.silly.test");
    router.bind_host(0, "web", "web.silly.test");

    if app.config.has_tls {

        router.apply_host_declarations(TLS_HOSTS);
        router.bind_host(2, "admin", "admin.silly.test");
        router.bind_default_host(2, "admin");
    } else {

        router.bind_host(1, "admin", "admin.silly.test");
        router.bind_default_host(1, "admin");
    }
}

fn handle(ctx: silly::Context<App, silly::NoStream> & , route: Route) {
    let body = match route {
        ApiHealth => {
            str("api-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope, "\n")
        },
        ApiItem => {
            let id = ctx.param("id");
            str("api-item|id=", id.value, "|listener=", ctx.request.listener_id, "\n")
        },
        WebHealth => {
            str("web-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope, "\n")
        },
        WebOnly => {
            str("web-only|listener=", ctx.request.listener_id, "\n")
        },
        AdminHealth => {
            str("admin-health|listener=", ctx.request.listener_id, "\n")
        },
        Status => {
            ctx.serve_status();
            return;
        },
        AdminStatus => {
            str("admin-status|listener=", ctx.request.listener_id, "\n")
        },
    };
    if silly::begin_response(ctx.response, 200) != silly::ResponseError.None {
        return;
    }
    if silly::add_header(ctx.response, "Content-Type", "text/plain; charset=utf-8") != silly::ResponseError.None {
        return;
    }
    if silly::append_body(ctx.response, body) != silly::ResponseError.None {
        return;
    }
    silly::prepare_response(ctx.response);
}

fn observe(app: App&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn io_worker(start: silly::WorkerStart, seed: Config) {
    silly::run_runtime_worker<Route>(start, seed, init_app, define_routes, handle, observe);
}

fn parse_default_index(text: u8[:]) -> i64 {
    if text == "-1" {
        return -1;
    }
    if text == "0" {
        return 0;
    }
    if text == "1" {
        return 1;
    }
    exit(2);
    return -1;
}

fn build_sni_context(api_cert: u8[:], api_key: u8[:], web_cert: u8[:], web_key: u8[:],
    default_index: i64, registry: silly::HostScopeRegistry) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: api_cert,
            key: api_key,
        },
        silly_tls::Certificate {
            chain: web_cert,
            key: web_key,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: default_index,
    };
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certs,
            declarations: TLS_HOSTS,
            identities: TLS_IDENTITIES,
            registry: registry,
            listener_id: 1,
            local_port: 8443,
            policy: silly_tls::Policy {
            },
        });
    if error.field != silly_tls::PolicyField.None || context.handle == 0 {
        exit(1);
    }
    return context;
}

fn build_dual_sni_context(certificates: DualSniCertificates,
    registry: silly::HostScopeRegistry) -> silly_tls::Context {
    let api_alternate: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: certificates.api_ec_cert,
            key: certificates.api_ec_key,
        }];
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: certificates.api_rsa_cert,
            key: certificates.api_rsa_key,
            alternate_pairs: api_alternate,
        },
        silly_tls::Certificate {
            chain: certificates.web_cert,
            key: certificates.web_key,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: certificates.default_index,
    };
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certs,
            declarations: TLS_HOSTS,
            identities: TLS_IDENTITIES,
            registry: registry,
            listener_id: 1,
            local_port: 8443,
            policy: silly_tls::Policy {
            },
        });
    if error.field != silly_tls::PolicyField.None || context.handle == 0 {
        exit(1);
    }
    return context;
}

fn build_mixed_context(raw_key: u8[:], web_cert: u8[:], web_key: u8[:],
    default_index: i64, registry: silly::HostScopeRegistry) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            format: silly_tls::CredentialFormat.RawPublicKey,
            raw_key: raw_key,
        },
        silly_tls::Certificate {
            chain: web_cert,
            key: web_key,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: default_index,
    };
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certs,
            declarations: TLS_HOSTS,
            identities: TLS_IDENTITIES,
            registry: registry,
            listener_id: 1,
            local_port: 8443,
            policy: silly_tls::Policy {
            },
        });
    if error.field != silly_tls::PolicyField.None || context.handle == 0 {
        exit(1);
    }
    return context;
}

fn serve_plain() {
    var l_http = silly_transport::listen("0.0.0.0", 18080, 128);
    var l_admin = silly_transport::listen("127.0.0.1", 8082, 128);
    var wake = silly_transport::wake_pair();
    if l_http.status != silly_transport::IoStatus.Ready
        || l_admin.status != silly_transport::IoStatus.Ready
        || wake.status != silly_transport::IoStatus.Ready {
        exit(1);
    }
    var listeners: silly_transport::Descriptor[2] = [
        l_http.descriptor,
        l_admin.descriptor,
    ];
    let result = silly::run_runtime_listeners(silly::RuntimeOptions {
            workers: 1,
            ..
        }, listeners, wake.reader, Config {
            has_tls: false,
        }, io_worker);
    silly_transport::close(wake.writer);
    if !result.ok {
        exit(1);
    }
}

fn serve_with_tls(argv: u8[:][:]) {
    let default_index = if argv.len >= 6 {
        parse_default_index(argv[5])
    } else {
        -1
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var app = App {
        config: Config {
            has_tls: true
        },
    };
    define_routes(router, app);
    let plan = silly::prepare(router);
    if plan.issue.error != silly::RouteError.None {
        exit(1);
    }
    let registry = silly::host_scope_registry(plan);
    var context = build_sni_context(argv[1], argv[2], argv[3], argv[4], default_index, registry);
    serve_tls_context(context);
}

fn serve_tls_context(context: silly_tls::Context) {
    var l_http = silly_transport::listen("0.0.0.0", 18080, 128);
    var l_https = silly_transport::listen("0.0.0.0", 8443, 128);
    var l_admin = silly_transport::listen("127.0.0.1", 8082, 128);
    var wake = silly_transport::wake_pair();
    if l_http.status != silly_transport::IoStatus.Ready
        || l_https.status != silly_transport::IoStatus.Ready
        || l_admin.status != silly_transport::IoStatus.Ready
        || wake.status != silly_transport::IoStatus.Ready {
        silly_tls::free_context(context);
        exit(1);
    }
    var listeners: silly_transport::Descriptor[3] = [
        l_http.descriptor,
        l_https.descriptor,
        l_admin.descriptor,
    ];
    let options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), 0, 0],
        listener_tls_context: [0, context.handle, 0, 0],
        workers: 1,
        ..
    };
    let result = silly::run_runtime_listeners(options, listeners, wake.reader, Config {
            has_tls: true,
        }, io_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    if !result.ok {
        exit(1);
    }
}

fn serve_dual(argv: u8[:][:]) {
    let default_index = if argv.len == 9 {
        parse_default_index(argv[8])
    } else {
        -1
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var app = App {
        config: Config {
            has_tls: true
        }
    };
    define_routes(router, app);
    let plan = silly::prepare(router);
    if plan.issue.error != silly::RouteError.None {
        exit(1);
    }
    let registry = silly::host_scope_registry(plan);
    let context = build_dual_sni_context(DualSniCertificates {
            api_rsa_cert: argv[2],
            api_rsa_key: argv[3],
            api_ec_cert: argv[4],
            api_ec_key: argv[5],
            web_cert: argv[6],
            web_key: argv[7],
            default_index: default_index,
        }, registry);
    serve_tls_context(context);
}

fn serve_mixed_with_tls(argv: u8[:][:]) {
    let default_index = if argv.len == 6 {
        parse_default_index(argv[5])
    } else {
        -1
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var app = App {
        config: Config {
            has_tls: true
        }
    };
    define_routes(router, app);
    let plan = silly::prepare(router);
    if plan.issue.error != silly::RouteError.None {
        exit(1);
    }
    let registry = silly::host_scope_registry(plan);
    let context = build_mixed_context(argv[2], argv[3], argv[4], default_index, registry);
    serve_tls_context(context);
}

fn::main() {
    let argv = args();
    if argv.len == 1 {
        virtual_hosts::serve_plain();
        return;
    }
    if argv.len == 5 || argv.len == 6 {
        if argv[1] == "mixed" {
            virtual_hosts::serve_mixed_with_tls(argv);
            return;
        }
        virtual_hosts::serve_with_tls(argv);
        return;
    }
    if (argv.len == 8 || argv.len == 9) && argv[1] == "dual" {
        virtual_hosts::serve_dual(argv);
        return;
    }
    exit(2);
}
