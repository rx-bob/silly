namespace virtual_hosts_fixture;

import silly from "../../../..";

import std;

import tls.hosts.tls_hosts;
import tls.tls;

extern fn silly_tls_rpk_supported() -> i64;

enum MixedRoute {
    ApiHealth,
    ApiWorker,
    ApiUpload,
    ApiLane,
    WebHealth,
    WebOnly,
    WebLane,
    AdminHealth,
    AdminStatus,
}

struct MixedConfig {
    http_port: i32,
    https_port: i32,
    https2_port: i32,
    tls_http_default: bool,
    switched_alias: bool,
    rpk_example_names: bool,
    auth_enabled: bool = false,
}

struct MixedHostTable {
    rows: silly::HostDeclaration[5],
}

struct SniContextOptions {
    leaf0_cert: u8[:],
    leaf0_key: u8[:],
    leaf1_cert: u8[:],
    leaf1_key: u8[:],
    fallback: i64,
    switched_alias: bool,
    listener_id: i64,
    local_port: i64,
    registry: silly::HostScopeRegistry,
}

struct DualSniContextOptions {
    api_rsa_cert: u8[:],
    api_rsa_key: u8[:],
    api_ec_cert: u8[:],
    api_ec_key: u8[:],
    web_cert: u8[:],
    web_key: u8[:],
    fallback: i64,
    switched_alias: bool,
    registry: silly::HostScopeRegistry,
    local_port: i64,
}

struct MixedRuntimeOptions {
    http_port: i32,
    https_port: i32,
    https2_port: i32,
    admin_port: i32,
    context: silly_tls::Context,
    context2: silly_tls::Context,
    seed: MixedConfig,
}

struct MixedTlsOptions {
    dual: bool,
    sni_default: i64,
    switched_alias: bool,
    https_port: i32,
    https2_port: i32,
}

struct MixedContexts {
    first: silly_tls::Context,
    second: silly_tls::Context,
}

const MIXED_TLS_IDENTITIES: silly_tls::HostIdentity[3] = [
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
    silly_tls::HostIdentity {
        listener_id: 2,
        scope: "web",
        certificate: 0,
    },
];

fn mixed_api_alias(switched_alias: bool, rpk_example_names: bool) -> const u8[:] {
    if rpk_example_names {
        return "ALT.EXAMPLE.COM.";
    }
    if switched_alias {
        return "switched.silly.test";
    }
    return "ALT.SILLY.TEST.";
}

fn mixed_host_table(switched_alias: bool, rpk_example_names: bool) -> MixedHostTable {
    return MixedHostTable {
        rows: [
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: if rpk_example_names {
                    "api.example.com"
                } else {
                    "api.silly.test"
                },
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: mixed_api_alias(switched_alias, rpk_example_names),
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "web",
                authority: if rpk_example_names {
                    "web.example.com"
                } else {
                    "web.silly.test"
                },
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: "shared.silly.test",
            },
            silly::HostDeclaration {
                listener_id: 2,
                scope: "web",
                authority: "shared.silly.test",
            },
        ],
    };
}

struct MixedApp {
    config: MixedConfig,
    is_lane: bool,
    owner: i64,
}

enum StreamRoute {
    ApiStream,
    WebStream,
}

struct StreamApp {
    unused: i64,
}

struct StreamState {
    payload: u8[..128] = [],
    sent: bool = false,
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

fn init_mixed_io(seed: MixedConfig, owner: silly::Owner) -> MixedApp {
    return MixedApp {
        config: seed,
        is_lane: false,
        owner: owner.id,
    };
}

fn init_mixed_lane(seed: MixedConfig, owner: silly::Owner) -> MixedApp {
    return MixedApp {
        config: seed,
        is_lane: true,
        owner: owner.id,
    };
}

fn define_mixed(router: silly::Router<MixedRoute>&, app: MixedApp&) {
    let lane_api = silly::RouteOptions {
        execution: silly::ExecutionClass.Lane {
            index: 0,
        },
        body_bytes_max: 8,
        ..
    };
    let lane_web = silly::RouteOptions {
        execution: silly::ExecutionClass.Lane {
            index: 0,
        },
        body_bytes_max: 16,
        ..
    };
    router.host("api") {
        api =>
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            automatic_options: true,
            ..
        };
        api.get("/health", MixedRoute.ApiHealth);
        api.get("/worker", MixedRoute.ApiWorker);
        api.post("/upload", MixedRoute.ApiUpload, silly::RouteOptions {
                body_bytes_max: 8,
                ..
            });
        api.post("/lane/:id", MixedRoute.ApiLane, lane_api);
    };
    router.host("web") {
        web =>
        web.get("/health", MixedRoute.WebHealth);
        web.get("/only-web", MixedRoute.WebOnly);
        web.post("/lane/:id", MixedRoute.WebLane, lane_web);
    };
    router.host("admin") {
        admin =>
        admin.get("/health", MixedRoute.AdminHealth);
        admin.get("/admin/status", MixedRoute.AdminStatus);
    };
    router.bind_host(0, "api", "api.silly.test");
    router.bind_host(0, "api", str("port.silly.test:", app.config.http_port));
    router.bind_host(0, "web", "web.silly.test");
    let hosts = mixed_host_table(app.config.switched_alias, app.config.rpk_example_names);
    router.apply_host_declarations(hosts.rows);
    if app.config.tls_http_default {
        router.bind_default_host(1, "web");
    }
    router.bind_host(3, "admin", "admin.silly.test");
    router.bind_default_host(3, "admin");
    if app.config.auth_enabled {
        router.bind_host(1, "admin", "admin.silly.test");
        router.bind_host(1, "api", "*.private.silly.test");
        router.bind_host(1, "api", str("port.silly.test:", app.config.https_port));
    }
}

fn handle_mixed(ctx: silly::Context<MixedApp, silly::NoStream> & , route: MixedRoute) {
    let body = match route {
        ApiHealth => {
            str("api-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        ApiWorker => {
            str("api-worker|owner=", ctx.app.owner)
        },
        ApiUpload => {
            var n: i64 = -1;
            match silly::body_view(ctx.request) {
                Available b => {
                    n = b.bytes.len;
                },
                Failed err => {
                    n = -1;
                },
            }
            str("api-upload|len=", n)
        },
        ApiLane => {
            assert(ctx.app.is_lane);
            let id = ctx.param("id");
            str("api-lane|id=", id.value, "|listener=", ctx.request.listener_id,
                "|scope=", ctx.request.host_selection.scope)
        },
        WebHealth => {
            str("web-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        WebOnly => {
            str("web-only|listener=", ctx.request.listener_id)
        },
        WebLane => {
            assert(ctx.app.is_lane);
            let id = ctx.param("id");
            str("web-lane|id=", id.value, "|listener=", ctx.request.listener_id,
                "|scope=", ctx.request.host_selection.scope)
        },
        AdminHealth => {
            str("admin-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        AdminStatus => {
            str("admin-secret|listener=", ctx.request.listener_id)
        },
    };
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn observe_mixed(app: MixedApp&, event: silly::Lifecycle<MixedRoute>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn mixed_io_worker(start: silly::WorkerStart, seed: MixedConfig) {
    silly::run_runtime_worker<MixedRoute>(start, seed, init_mixed_io, define_mixed, handle_mixed, observe_mixed);
}

thread_fn mixed_lane_worker(start: silly::LaneStart, seed: MixedConfig) {
    silly::run_executor_lane<MixedRoute>(start, seed, init_mixed_lane, define_mixed, handle_mixed, observe_mixed);
}

fn build_sni_context(options: SniContextOptions) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[>..] = [];
    if options.listener_id == 1 {
        credentials.push(silly_tls::Certificate {
                chain: options.leaf0_cert,
                key: options.leaf0_key,
            });
        credentials.push(silly_tls::Certificate {
                chain: options.leaf1_cert,
                key: options.leaf1_key,
            });
    } else {
        credentials.push(silly_tls::Certificate {
                chain: options.leaf1_cert,
                key: options.leaf1_key,
            });
    }
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: options.fallback,
    };
    let hosts = mixed_host_table(options.switched_alias, false);
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certs,
            declarations: hosts.rows,
            identities: MIXED_TLS_IDENTITIES,
            registry: options.registry,
            listener_id: options.listener_id,
            local_port: options.local_port,
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn build_dual_sni_context(options: DualSniContextOptions) -> silly_tls::Context {
    let api_alternate: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: options.api_ec_cert,
            key: options.api_ec_key,
        }];
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: options.api_rsa_cert,
            key: options.api_rsa_key,
            alternate_pairs: api_alternate,
        },
        silly_tls::Certificate {
            chain: options.web_cert,
            key: options.web_key,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: options.fallback,
    };
    let hosts = mixed_host_table(options.switched_alias, false);
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certs,
            declarations: hosts.rows,
            identities: MIXED_TLS_IDENTITIES,
            registry: options.registry,
            listener_id: 1,
            local_port: options.local_port,
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn build_rpk_context(raw_key: u8[:], web_cert: u8[:], web_key: u8[:],
    fallback: i64, registry: silly::HostScopeRegistry, local_port: i64) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            format: silly_tls::CredentialFormat.RawPublicKey,
            raw_key: raw_key,
        },
        silly_tls::Certificate {
            chain: web_cert,
            key: web_key
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: fallback
    };
    let hosts = mixed_host_table(false, true);
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certs,
            declarations: hosts.rows,
            identities: MIXED_TLS_IDENTITIES,
            registry: registry,
            listener_id: 1,
            local_port: local_port,
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}
