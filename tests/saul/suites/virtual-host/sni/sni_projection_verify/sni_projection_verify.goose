namespace virtual_host_sni;

import overflow from "./overflow";
import saul from "../../../../../../../saul.goose";
import sni_handshakes from "../sni_handshakes";
import sni_plans from "../sni_plans";
import sni_projection from "../sni_projection";
import sni_types from "../sni_types";
import virtual_host_replay from "../../virtual-host/replay";

import tls.hosts.tls_hosts;
import tls.tls;

struct ProjectedRouteInputs {
    bundle: i64,
    ca_pem: const u8[:],
    credentials: silly_tls::Certificate[1],
    identities: silly_tls::HostIdentity[1],
    declarations: silly::HostDeclaration[5],
    registry: silly::HostScopeRegistry,
}

fn prepare_projected_context(certificates: silly_tls::Certificates,
    declarations: const silly::HostDeclaration[:], identities: const silly_tls::HostIdentity[:],
    registry: silly::HostScopeRegistry, local_port: i64) -> silly_tls::Context, silly_tls::MapError {
    return silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certificates,
            declarations: declarations,
            identities: identities,
            registry: registry,
            listener_id: 1,
            local_port: local_port,
            policy: silly_tls::Policy {
            },
        });
}

fn verify_projected_conflict_replay(bundle: i64, certs_dir: const u8[:]) {
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    let credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: api_pem,
            key: api_key
        },
        silly_tls::Certificate {
            chain: web_pem,
            key: web_key
        },
    ];
    let declarations: silly::HostDeclaration[3] = [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "api.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "conflict.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "web",
            authority: "CONFLICT.EXAMPLE.COM."
        },
    ];
    let identities: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0
        },
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "web",
            certificate: 1
        },
    ];
    var route_entries: silly::RouteEntry<ProjectionRoute>[>..] = [];
    var route_segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var route_router = silly::Router<ProjectionRoute> {
        entries: route_entries,
        segments: route_segments,
        bytes: route_bytes,
        ..
    };
    route_router.host("api") {
        api => api.get("/api", ProjectionRoute.Api);
    };
    route_router.host("web") {
        web => web.get("/web", ProjectionRoute.Web);
    };
    let route_plan = silly::prepare(route_router);
    assert(route_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(route_plan);

    verify_conflict_replay(bundle, credentials, declarations, identities, registry);
}

fn verify_conflict_replay(bundle: i64, credentials: silly_tls::Certificate[2],
    declarations: silly::HostDeclaration[3], identities: silly_tls::HostIdentity[2],
    registry: silly::HostScopeRegistry) {
    let model_result = model_project_sni(declarations, identities, 1, -1,
        "conflict.example.com");
    assert(model_result == -2);

    let replay = saul::replay_start(bundle, "SniMapPlan");
    assert(replay != 0);
    defer saul::replay_free(replay);
    let init_flags = SniPlanFlags {
    };
    virtual_host_replay::begin_init(replay, "host_projection_conflict", "[]",
        sni_plan_state_json(false, init_flags));
    let conflict_flags = SniPlanFlags {
        conflict: true,
        ..
    };
    virtual_host_replay::step_action(replay, "host_projection_conflict", "configure",
        "true,false,false", sni_plan_state_json(true, conflict_flags));
    virtual_host_replay::begin_action(replay, "host_projection_conflict", "reject_preparation", "");
    let context, error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, declarations, identities, registry, -1);
    assert(context.handle == 0);
    assert(error.field == silly_tls::PolicyField.Duplicate);
    assert(error.index == 2);
    assert(error.detail == 1);
    replay_conflict_fold(bundle, error.index, error.detail);
    let rejected = SniPlanFlags {
        conflict: true,
        published: false,
        error_code: 1,
        ..
    };
    virtual_host_replay::finish_action(replay, "host_projection_conflict",
        sni_plan_state_json(true, rejected));
    print("production projection case passed: host_projection_conflict");
}

fn verify_projected_port_success(inputs: ProjectedRouteInputs, port: i64) {
    assert(model_project_sni(inputs.declarations, inputs.identities, 1, port, "port.example.com") == 0);
    let context, error = prepare_projected_context(silly_tls::Certificates {
            credentials: inputs.credentials,
            default: -1
        }, inputs.declarations, inputs.identities, inputs.registry, port);
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    defer silly_tls::free_context(context);
    probe_and_replay_sni(inputs.bundle, context.handle, inputs.ca_pem, SniProbeCase {
            label: "sni_projected_matching_local_port",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "port.example.com",
            action_name: "select_known_sni",
            matched_listener: 1,
            has_matched_cred: true,
            matched_cred: 10,
            expected_cred: 10,
        });
    assert(model_project_sni(inputs.declarations, inputs.identities, 1, port,
        "other.example.com") == -1);
    probe_and_replay_sni(inputs.bundle, context.handle, inputs.ca_pem, SniProbeCase {
            label: "sni_projected_other_listener_excluded",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "other.example.com",
            action_name: "select_unknown_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 0,
        });
}

fn verify_projected_port_exclusions(inputs: ProjectedRouteInputs, actual_port: i64) {
    let wrong_port = actual_port - 1;
    assert(wrong_port > 0);
    for port_case in[wrong_port, -1] {
        assert(model_project_sni(inputs.declarations, inputs.identities, 1, port_case,
            "port.example.com") == -1);
        let context, error = prepare_projected_context(silly_tls::Certificates {
                credentials: inputs.credentials,
                default: -1
            }, inputs.declarations, inputs.identities, inputs.registry, port_case);
        assert(error.field == silly_tls::PolicyField.None);
        assert(context.handle != 0);
        probe_and_replay_sni(inputs.bundle, context.handle, inputs.ca_pem, SniProbeCase {
                label: if port_case < 0 {
                    "sni_projected_ephemeral_excludes_port"
                } else {
                    "sni_projected_wrong_port_excluded"
                },
                accepting_listener: 1,
                has_def: false,
                def_cred: 0,
                first_cred: 10,
                sni_name: "port.example.com",
                action_name: "select_unknown_sni",
                matched_listener: 0,
                has_matched_cred: false,
                matched_cred: 0,
                expected_cred: 0,
            });
        silly_tls::free_context(context);
    }
}

fn verify_projected_default(inputs: ProjectedRouteInputs) {
    assert(model_project_sni(inputs.declarations, inputs.identities, 1, -1, "api.example.com") == 0);
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: silly_tls::Certificates {
                credentials: inputs.credentials,
                default: 0
            },
            declarations: inputs.declarations,
            identities: inputs.identities,
            registry: inputs.registry,
            listener_id: 1,
            local_port: -1,
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    defer silly_tls::free_context(context);
    probe_and_replay_sni(inputs.bundle, context.handle, inputs.ca_pem, SniProbeCase {
            label: "sni_projected_explicit_default_unknown",
            accepting_listener: 1,
            has_def: true,
            def_cred: 10,
            first_cred: 10,
            sni_name: "unknown.example.com",
            action_name: "select_unknown_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 10,
        });
}

fn verify_dangling_identity(credentials: silly_tls::Certificate[1],
    declarations: silly::HostDeclaration[5], registry: silly::HostScopeRegistry) {
    let dangling: silly_tls::HostIdentity[1] = [silly_tls::HostIdentity {
            listener_id: 1,
            scope: "missing",
            certificate: 0,
        }];
    let _, dangling_error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            default: -1
        }, declarations, dangling, registry, -1);
    assert(dangling_error.field == silly_tls::PolicyField.Limit);
    assert(dangling_error.index == 0);
}

fn verify_undeclared_scope(credentials: silly_tls::Certificate[1],
    registry: silly::HostScopeRegistry) {
    let undeclared_hosts: silly::HostDeclaration[1] = [silly::HostDeclaration {
            listener_id: 1,
            scope: "missing",
            authority: "missing.example.com",
        }];
    let undeclared_identity: silly_tls::HostIdentity[1] = [silly_tls::HostIdentity {
            listener_id: 1,
            scope: "missing",
            certificate: 0,
        }];
    let _, scope_error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            default: -1
        }, undeclared_hosts, undeclared_identity, registry, -1);
    assert(scope_error.field == silly_tls::PolicyField.Limit);
    assert(scope_error.index == 0);
}

fn verify_invalid_default(credentials: silly_tls::Certificate[1],
    declarations: silly::HostDeclaration[5], identities: silly_tls::HostIdentity[1],
    registry: silly::HostScopeRegistry) {
    let _, default_error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            default: 4
        }, declarations, identities, registry, -1);
    assert(default_error.field == silly_tls::PolicyField.Limit);
    assert(default_error.index == 4);
}

fn verify_existing_bindings(credentials: silly_tls::Certificate[1],
    declarations: silly::HostDeclaration[5], identities: silly_tls::HostIdentity[1],
    registry: silly::HostScopeRegistry) {
    let bindings: silly_tls::Binding[1] = [silly_tls::Binding {
            name: "explicit.example.com",
            certificate: 0,
        }];
    let _, binding_error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            bindings: bindings,
            default: -1
        }, declarations, identities, registry, -1);
    assert(binding_error.field == silly_tls::PolicyField.Limit);
    assert(binding_error.index == 0);
}

fn verify_projected_validation_errors(credentials: silly_tls::Certificate[1],
    identities: silly_tls::HostIdentity[1], declarations: silly::HostDeclaration[5],
    registry: silly::HostScopeRegistry) {
    verify_dangling_identity(credentials, declarations, registry);
    verify_undeclared_scope(credentials, registry);
    verify_invalid_default(credentials, declarations, identities, registry);
    verify_existing_bindings(credentials, declarations, identities, registry);
}

fn configure_projected_route_scopes(router: silly::Router<ProjectionRoute>&) {
    router.host("api") {
        api => api.get("/api", ProjectionRoute.Api);
    };
    router.host("http_only") {
        http => http.get("/http", ProjectionRoute.HttpOnly);
    };
}

fn projected_host_declarations(port_authority: const u8[:]) -> silly::HostDeclaration[5] {
    return [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "api.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: port_authority
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "http_only",
            authority: "*.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "127.0.0.1"
        },
        silly::HostDeclaration {
            listener_id: 2,
            scope: "api",
            authority: "other.example.com"
        },
    ];
}

fn verify_projected_host_eligibility(bundle: i64, certs_dir: const u8[:], ca_pem: const u8[:]) {
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let credentials: silly_tls::Certificate[1] = [silly_tls::Certificate {
            chain: api_pem,
            key: api_key,
        }];
    let identities: silly_tls::HostIdentity[1] = [silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0,
        }];
    var entries: silly::RouteEntry<ProjectionRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<ProjectionRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    configure_projected_route_scopes(router);
    let route_plan = silly::prepare(router);
    assert(route_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(route_plan);
    let listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var descriptor = listener.descriptor;
    defer silly_transport::close(descriptor);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    assert(port.count > 0);
    let port_authority = str("port.example.com:", port.count);
    let declarations = projected_host_declarations(port_authority);
    let inputs = ProjectedRouteInputs {
        bundle: bundle,
        ca_pem: ca_pem,
        credentials: credentials,
        identities: identities,
        declarations: declarations,
        registry: registry,
    };
    verify_projected_port_success(inputs, port.count);
    verify_projected_port_exclusions(inputs, port.count);
    verify_projected_default(inputs);
    verify_projected_validation_errors(credentials, identities, declarations, registry);
    verify_projected_overflow(credentials, identities, registry);
}
