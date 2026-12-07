namespace virtual_hosts_fixture;

import silly from "../../../..";
import tls from "../../../../packages/tls";

import tls.hosts.tls_hosts;
import tls.tls;

extern fn silly_tls_map_certificate_count(context: i64) -> i64;

extern fn silly_tls_map_client_ca_store_count(context: i64) -> i64;

extern fn silly_tls_map_client_ca_store_shared(context: i64, certificate: i64) -> i64;

struct AuthPrepInputs {
    credential: silly_tls::Certificate,
    declarations: silly::HostDeclaration[3],
    identities: silly_tls::HostIdentity[3],
    registry: silly::HostScopeRegistry,
    port: i64,
    ca_a: const u8[:],
    ca_b: const u8[:],
}

fn auth_prepare_options(inputs: AuthPrepInputs, declarations: const silly::HostDeclaration[:],
    identities: const silly_tls::HostIdentity[:], default_slot: i64, policy: silly_tls::Policy)
    -> silly_tls::Context, silly_tls::MapError {
    let credentials: silly_tls::Certificate[1] = [inputs.credential];
    return silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: silly_tls::Certificates {
                credentials: credentials,
                default: default_slot,
            },
            declarations: declarations,
            identities: identities,
            registry: inputs.registry,
            listener_id: 1,
            local_port: inputs.port,
            policy: policy,
        });
}

fn check_auth_choices(inputs: AuthPrepInputs) {
    let policy = silly_tls::Policy {
    };
    let valid, valid_error = auth_prepare_options(inputs, inputs.declarations, inputs.identities, -1, policy);
    assert(valid_error.field == silly_tls::PolicyField.None);
    assert(valid.handle != 0);
    assert(silly_tls_map_certificate_count(valid.handle) == 2);
    assert(silly_tls_map_client_ca_store_count(valid.handle) == 2);
    assert(silly_tls_map_client_ca_store_shared(valid.handle, 0) == 1);
    assert(silly_tls_map_client_ca_store_shared(valid.handle, 1) == 1);
    silly_tls::free_context(valid);

    let wildcard: silly::HostDeclaration[2] = [
        inputs.declarations[0],
        silly::HostDeclaration {
            listener_id: 1,
            scope: "web",
            authority: "*.web.silly.test",
        },
    ];
    let wildcard_context, wildcard_error = auth_prepare_options(inputs, wildcard, inputs.identities, -1, policy);
    assert(wildcard_error.field == silly_tls::PolicyField.None);
    assert(wildcard_context.handle != 0);
    assert(silly_tls_map_certificate_count(wildcard_context.handle) == 1);
    assert(silly_tls_map_client_ca_store_count(wildcard_context.handle) == 2);
    silly_tls::free_context(wildcard_context);

    let ambiguous, ambiguous_error = auth_prepare_options(inputs, inputs.declarations, inputs.identities, 0, policy);
    assert(ambiguous.handle == 0);
    assert(ambiguous_error.field == silly_tls::PolicyField.Duplicate);
    assert(ambiguous_error.index == 2);
    assert(ambiguous_error.detail == 0);
}

fn check_auth_conflicts(inputs: AuthPrepInputs) {
    let policy = silly_tls::Policy {
    };
    let duplicate: silly_tls::HostIdentity[3] = [
        inputs.identities[0],
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0,
            client_auth: silly_tls::ClientAuth.Require {
                ca_file: inputs.ca_b,
            },
        },
        inputs.identities[2],
    ];
    let invalid, invalid_error = auth_prepare_options(inputs, inputs.declarations, duplicate, -1, policy);
    assert(invalid.handle == 0);
    assert(invalid_error.field == silly_tls::PolicyField.Duplicate);
    assert(invalid_error.index == 1);
    assert(invalid_error.detail == 0);

    let alias_conflict: silly::HostDeclaration[3] = [
        inputs.declarations[0],
        inputs.declarations[1],
        silly::HostDeclaration {
            listener_id: 1,
            scope: "web",
            authority: "ALT.SILLY.TEST.",
        },
    ];
    let duplicate_name, duplicate_name_error = auth_prepare_options(
        inputs, alias_conflict, inputs.identities, -1, policy);
    assert(duplicate_name.handle == 0);
    assert(duplicate_name_error.field == silly_tls::PolicyField.Duplicate);
    assert(duplicate_name_error.index == 2);
    assert(duplicate_name_error.detail == 1);
}

fn check_auth_rollback(inputs: AuthPrepInputs) {
    let missing = str(inputs.ca_a, ".not-present");
    for path in["", "invalid\x00path", missing] {
        let late: silly_tls::HostIdentity[2] = [
            inputs.identities[0],
            silly_tls::HostIdentity {
                listener_id: 1,
                scope: "web",
                certificate: 0,
                client_auth: silly_tls::ClientAuth.Require {
                    ca_file: path,
                },
            },
        ];
        let rejected, reason = auth_prepare_options(inputs, inputs.declarations, late, -1, silly_tls::Policy {
            });
        assert(rejected.handle == 0);
        assert(reason.field == silly_tls::PolicyField.ClientCa);
    }

    let inherited: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0,
        },
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "web",
            certificate: 0,
            client_auth: silly_tls::ClientAuth.Disabled,
        },
    ];
    let inherited_context, inherited_error = auth_prepare_options(inputs, inputs.declarations, inherited, -1,
        silly_tls::Policy {
            client_auth: silly_tls::ClientAuth.Require {
                ca_file: inputs.ca_a,
            },
        });
    assert(inherited_error.field == silly_tls::PolicyField.None);
    assert(inherited_context.handle != 0);
    assert(silly_tls_map_certificate_count(inherited_context.handle) == 2);
    assert(silly_tls_map_client_ca_store_count(inherited_context.handle) == 1);
    silly_tls::free_context(inherited_context);
}

fn check_public_store_count(inputs: AuthPrepInputs) {
    let public: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0,
        },
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "web",
            certificate: 0,
            client_auth: silly_tls::ClientAuth.Disabled,
        },
    ];
    let context, error = auth_prepare_options(inputs, inputs.declarations, public, 0, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    assert(silly_tls_map_client_ca_store_count(context.handle) == 0);
    silly_tls::free_context(context);
}

fn check_rpk_store_sharing(inputs: AuthPrepInputs) {
    let supported = silly_tls::silly_tls_rpk_supported() != 0;
    let credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            format: silly_tls::CredentialFormat.RawPublicKey,
            raw_key: inputs.credential.key,
        },
        inputs.credential,
    ];
    let identities: silly_tls::HostIdentity[2] = [
        inputs.identities[0],
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "web",
            certificate: 1,
            client_auth: silly_tls::ClientAuth.Require {
                ca_file: inputs.ca_b,
            },
        },
    ];
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: silly_tls::Certificates {
                credentials: credentials,
                default: -1,
            },
            declarations: inputs.declarations,
            identities: identities,
            registry: inputs.registry,
            listener_id: 1,
            local_port: inputs.port,
            policy: silly_tls::Policy {
            },
        });
    if !supported {
        assert(context.handle == 0);
        assert(error.field == silly_tls::PolicyField.Unsupported);
        return;
    }
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    assert(silly_tls_map_client_ca_store_count(context.handle) == 2);
    assert(silly_tls_map_client_ca_store_shared(context.handle, 0) == 1);
    assert(silly_tls_map_client_ca_store_shared(context.handle, 1) == 1);
    silly_tls::free_context(context);
}

fn auth_preparation_checks(chain: const u8[:], key: const u8[:], ca_a: const u8[:],
    ca_b: const u8[:], registry: silly::HostScopeRegistry, port: i64) {
    let api = silly_tls::HostIdentity {
        listener_id: 1,
        scope: "api",
        certificate: 0,
        client_auth: silly_tls::ClientAuth.Require {
            ca_file: ca_a,
        },
    };
    let inputs = AuthPrepInputs {
        credential: silly_tls::Certificate {
            chain: chain,
            key: key,
        },
        declarations: [
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: "api.silly.test",
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: "alt.silly.test",
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "web",
                authority: "web.silly.test",
            },
        ],
        identities: [
            api,
            api,
            silly_tls::HostIdentity {
                listener_id: 1,
                scope: "web",
                certificate: 0,
                client_auth: silly_tls::ClientAuth.Require {
                    ca_file: ca_b,
                },
            },
        ],
        registry: registry,
        port: port,
        ca_a: ca_a,
        ca_b: ca_b,
    };
    check_auth_choices(inputs);
    check_auth_conflicts(inputs);
    check_auth_rollback(inputs);
    check_public_store_count(inputs);
    check_rpk_store_sharing(inputs);
    print("client-auth prepared trust stores: distinct=2, inherited=1, all-disabled=0");
}
