namespace virtual_host_sni;

import saul from "../../../../../../../saul.goose";
import sni_handshakes from "../sni_handshakes";
import sni_plans from "../sni_plans";
import sni_projection from "../sni_projection";
import sni_projection_verify from "../sni_projection_verify";
import sni_types from "../sni_types";
import virtual_host_replay from "../../virtual-host/replay";

import tls.hosts.tls_hosts;
import tls.tls;

fn verify_sni_baseline(bundle: i64, ca_pem: const u8[:], api_pem: const u8[:],
    api_key: const u8[:], web_pem: const u8[:], web_key: const u8[:]) {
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
    let bindings: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "web.example.com",
            certificate: 1
        },
    ];
    verify_sni_with_default(bundle, ca_pem, credentials, bindings);
    verify_sni_no_default(bundle, ca_pem, credentials, bindings);
}

fn configure_sni_scope(router: silly::Router<ProjectionRoute>&) {
    router.host("api") {
        api => api.get("/api", ProjectionRoute.Api);
    };
    router.host("web") {
        web => web.get("/web", ProjectionRoute.Web);
    };
}

fn declared_alias_certificates(api_pem: const u8[:], api_key: const u8[:],
    web_pem: const u8[:], web_key: const u8[:]) -> silly_tls::Certificate[2] {
    return [
        silly_tls::Certificate {
            chain: api_pem,
            key: api_key
        },
        silly_tls::Certificate {
            chain: web_pem,
            key: web_key
        },
    ];
}

fn declared_alias_hosts() -> silly::HostDeclaration[3] {
    return [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "api.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "ALT.EXAMPLE.COM."
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "web",
            authority: "web.example.com"
        },
    ];
}

fn declared_alias_identities() -> silly_tls::HostIdentity[2] {
    return [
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
}

fn verify_sni_declared_alias(bundle: i64, ca_pem: const u8[:],
    api_pem: const u8[:], api_key: const u8[:], web_pem: const u8[:], web_key: const u8[:]) {
    var entries: silly::RouteEntry<ProjectionRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<ProjectionRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    configure_sni_scope(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(plan);
    let credentials = declared_alias_certificates(api_pem, api_key, web_pem, web_key);
    let hosts = declared_alias_hosts();
    let identities = declared_alias_identities();
    let context, error = silly_tls_hosts::prepare_host_certificates(
        silly_tls_hosts::HostCertificateOptions {
            certificates: silly_tls::Certificates {
                credentials: credentials,
                default: -1
            },
            declarations: hosts,
            identities: identities,
            registry: registry,
            listener_id: 1,
            local_port: -1,
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    defer silly_tls::free_context(context);
    let index = model_project_sni(hosts, identities, 1, -1, "alt.example.com");
    let credential = observed_credential_for_index(index);
    assert(credential == 10);
    probe_and_replay_sni(bundle, context.handle, ca_pem, SniProbeCase {
            label: "sni_declared_alias_projects_to_api_leaf",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "alt.example.com",
            action_name: "select_known_sni",
            matched_listener: 1,
            has_matched_cred: credential >= 0,
            matched_cred: credential,
            expected_cred: credential,
        });
}

fn verify_sni_admin(bundle: i64, ca_pem: const u8[:], admin_pem: const u8[:], admin_key: const u8[:]) {
    let credentials: silly_tls::Certificate[1] = [
        silly_tls::Certificate {
            chain: admin_pem,
            key: admin_key
        },
    ];
    let bindings: silly_tls::Binding[1] = [
        silly_tls::Binding {
            name: "admin.internal",
            certificate: 0
        },
    ];
    var context, error = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials,
            bindings: bindings,
            default: -1,
        }, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    defer silly_tls::free_context(context);
    probe_and_replay_sni(bundle, context.handle, ca_pem, SniProbeCase {
            label: "sni_l2_known_admin",
            accepting_listener: 2,
            has_def: false,
            def_cred: 0,
            first_cred: 30,
            sni_name: "admin.internal",
            action_name: "select_known_sni",
            matched_listener: 2,
            has_matched_cred: true,
            matched_cred: 30,
            expected_cred: 30,
        });
}

fn verify_sni_selections(bundle: i64, certs_dir: const u8[:]) {
    let ca_pem = str(certs_dir, "/ca.pem");
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    verify_sni_baseline(bundle, ca_pem, api_pem, api_key, web_pem, web_key);
    verify_sni_declared_alias(bundle, ca_pem, api_pem, api_key, web_pem, web_key);
    verify_sni_admin(bundle, ca_pem, str(certs_dir, "/admin.pem"),
        str(certs_dir, "/admin.key"));
    verify_projected_host_eligibility(bundle, certs_dir, ca_pem);
    verify_projected_conflict_replay(bundle, certs_dir);
}
