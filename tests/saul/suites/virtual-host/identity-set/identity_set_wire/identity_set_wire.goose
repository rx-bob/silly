namespace virtual_host_identity_set;

import identity_set_replay from "../identity_set_replay";

import os;

import tls.tls;

struct IdentityProbeInput {
    context_handle: i64,
    ca_path: const u8[:],
    host: const u8[:],
    tls_version: i32,
    sigalgs: const u8[:],
    expected_leaf_sha256: const u8[:],
    expected_intermediate_sha256: const u8[:],
}

extern fn vh_identity_probe_create(context_handle: i64, tls_version: i32) -> i64;

extern fn vh_identity_probe_set_text(probe: i64, field: i64, value: const u8[:]) -> i64;

extern fn vh_identity_probe_free(probe: i64);

extern fn vh_tls_probe_identity(probe: i64) -> i64;

fn probe_identity(input: IdentityProbeInput) -> i64 {
    let probe = vh_identity_probe_create(input.context_handle, input.tls_version);
    assert(probe != 0);
    defer vh_identity_probe_free(probe);
    assert(vh_identity_probe_set_text(probe, 0, input.ca_path) == 1);
    assert(vh_identity_probe_set_text(probe, 1, input.host) == 1);
    assert(vh_identity_probe_set_text(probe, 2, input.sigalgs) == 1);
    assert(vh_identity_probe_set_text(probe, 3, input.expected_leaf_sha256) == 1);
    assert(vh_identity_probe_set_text(probe, 4, input.expected_intermediate_sha256) == 1);
    return vh_tls_probe_identity(probe);
}

struct IdentityWireContext {
    bundle: i64,
    context: i64,
    ca: const u8[:],
    order: i64,
    tls_versions: i32[2],
}

struct IdentityFiles {
    rsa_leaf: u8[:],
    rsa_issuer: u8[:],
    ec_leaf: u8[:],
    ec_issuer: u8[:],
    web_leaf: u8[:],
    web_issuer: u8[:],
}

struct IdentityFixtureSet {
    rsa: silly_tls::CredentialPair,
    ec: silly_tls::CredentialPair,
    web: silly_tls::CredentialPair,
    aliases: silly_tls::Binding[3],
    web_aliases: silly_tls::Binding[3],
    tls_versions: i32[2],
    files: IdentityFiles,
}

struct IdentityFamilyProbe {
    wire: IdentityWireContext,
    host: const u8[:],
    tls_version: i32,
    family: i64,
    leaf: u8[:],
    issuer: u8[:],
    label: const u8[:],
    replay: bool,
}

fn verify_identity_family(probe: IdentityFamilyProbe) -> i64 {
    let sigalgs = if probe.family == 1 {
        "rsa_pss_rsae_sha256"
    } else {
        "ecdsa_secp256r1_sha256"
    };
    let observed = probe_identity(IdentityProbeInput {
            context_handle: probe.wire.context,
            ca_path: probe.wire.ca,
            host: probe.host,
            tls_version: probe.tls_version,
            sigalgs: sigalgs,
            expected_leaf_sha256: probe.leaf,
            expected_intermediate_sha256: probe.issuer,
        });
    assert_probe_outcome(str(probe.label, "_order", probe.wire.order, "_v",
        probe.tls_version, "_family", probe.family), observed, probe.family);
    if probe.replay {
        replay_choice(probe.wire.bundle,
            str(probe.label, "_order", probe.wire.order, "_v", probe.tls_version,
            "_family", probe.family), 3, probe.family, 3, observed);
    }
    return observed;
}

fn verify_identity_api_dual(wire: IdentityWireContext) {
    for tls_version in wire.tls_versions {
        let observed = probe_identity(IdentityProbeInput {
                context_handle: wire.context,
                ca_path: wire.ca,
                host: "api.silly.test",
                tls_version: tls_version,
                sigalgs: "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256",
                expected_leaf_sha256: "",
                expected_intermediate_sha256: "",
            });
        if observed == -1 || observed == -2 {
            assert_probe_outcome(str("api_dual_order", wire.order, "_v", tls_version), observed, 1);
        }
        assert(observed == 1 || observed == 2);
        replay_choice(wire.bundle, str("api_dual_order", wire.order, "_v", tls_version),
            3, 3, 3, observed);
        replay_choice(wire.bundle,
            str("api_dual_allowed_rsa_order", wire.order, "_v", tls_version), 3, 3, 3, 1);
        replay_choice(wire.bundle,
            str("api_dual_allowed_ec_order", wire.order, "_v", tls_version), 3, 3, 3, 2);
        replay_choice(wire.bundle,
            str("rsa_singleton_allowed_order", wire.order, "_v", tls_version), 1, 1, 3, 1);
        replay_choice(wire.bundle,
            str("rsa_singleton_excludes_ec_order", wire.order, "_v", tls_version), 1, 2, 3, 0);
        replay_choice(wire.bundle,
            str("ec_singleton_allowed_order", wire.order, "_v", tls_version), 2, 2, 3, 2);
        replay_choice(wire.bundle,
            str("ec_singleton_excludes_rsa_order", wire.order, "_v", tls_version), 2, 1, 3, 0);
    }
}

fn verify_identity_api_selection(wire: IdentityWireContext, files: IdentityFiles) {
    for tls_version in wire.tls_versions {
        verify_identity_family(IdentityFamilyProbe {
                wire: wire,
                host: "api.silly.test",
                tls_version: tls_version,
                family: 1,
                leaf: files.rsa_leaf,
                issuer: files.rsa_issuer,
                label: "api",
                replay: true,
            });
        verify_identity_family(IdentityFamilyProbe {
                wire: wire,
                host: "api.silly.test",
                tls_version: tls_version,
                family: 2,
                leaf: files.ec_leaf,
                issuer: files.ec_issuer,
                label: "api",
                replay: true,
            });
        verify_identity_family(IdentityFamilyProbe {
                wire: wire,
                host: "alt.silly.test",
                tls_version: tls_version,
                family: 1,
                leaf: files.rsa_leaf,
                issuer: files.rsa_issuer,
                label: "alias",
                replay: false,
            });
        verify_identity_family(IdentityFamilyProbe {
                wire: wire,
                host: "alt.silly.test",
                tls_version: tls_version,
                family: 2,
                leaf: files.ec_leaf,
                issuer: files.ec_issuer,
                label: "alias",
                replay: false,
            });
    }
    verify_identity_api_dual(wire);
}

fn verify_identity_web(wire: IdentityWireContext, files: IdentityFiles) {
    let observed = probe_identity(IdentityProbeInput {
            context_handle: wire.context,
            ca_path: wire.ca,
            host: "web.silly.test",
            tls_version: 0x0303,
            sigalgs: "rsa_pss_rsae_sha256",
            expected_leaf_sha256: files.web_leaf,
            expected_intermediate_sha256: files.web_issuer,
        });
    if observed != 1 {
        print("production mismatch web_rsa_baseline order=", wire.order, " observed=", observed);
        assert(false);
    }
    replay_choice(wire.bundle, str("web_rsa_order", wire.order), 1, 1, 3, observed);
    let unrelated = probe_identity(IdentityProbeInput {
            context_handle: wire.context,
            ca_path: wire.ca,
            host: "wrong.silly.test",
            tls_version: 0x0303,
            sigalgs: "rsa_pss_rsae_sha256",
            expected_leaf_sha256: files.web_leaf,
            expected_intermediate_sha256: files.web_issuer,
        });
    assert(unrelated == -2);
    print("identity unrelated verification failure distinguished: order=", wire.order);
    let incompatible = probe_identity(IdentityProbeInput {
            context_handle: wire.context,
            ca_path: wire.ca,
            host: "web.silly.test",
            tls_version: 0x0304,
            sigalgs: "ecdsa_secp256r1_sha256",
            expected_leaf_sha256: "",
            expected_intermediate_sha256: "",
        });
    if incompatible == -1 || incompatible == -2 {
        assert_probe_outcome(str("web_no_cross_set_order", wire.order), incompatible, 0);
    }
    assert(incompatible == -3);
    replay_choice(wire.bundle, str("web_no_cross_set_order", wire.order), 1, 2, 3, 0);
    print("identity wire matrix passed: member_order=", wire.order);
}

struct IdentityCertificateMap {
    credentials: silly_tls::Certificate[2],
    bindings: silly_tls::Binding[3],
    default: i64,
}

fn verify_identity_order(bundle: i64, ca: const u8[:], order: i64,
    fixtures: IdentityFixtureSet) {
    let rsa_ec: silly_tls::CredentialPair[1] = [fixtures.ec];
    let ec_rsa: silly_tls::CredentialPair[1] = [fixtures.rsa];
    let api = if order == 0 {
        silly_tls::Certificate {
            chain: fixtures.rsa.chain,
            key: fixtures.rsa.key,
            alternate_pairs: rsa_ec
        }
    } else {
        silly_tls::Certificate {
            chain: fixtures.ec.chain,
            key: fixtures.ec.key,
            alternate_pairs: ec_rsa
        }
    };
    let credentials: silly_tls::Certificate[2] = if order == 0 {
        [api, silly_tls::Certificate {
                chain: fixtures.web.chain,
                key: fixtures.web.key
            }]
    } else {
        [silly_tls::Certificate {
                chain: fixtures.web.chain,
                key: fixtures.web.key
            }, api]
    };
    let bindings = if order == 0 {
        fixtures.aliases
    } else {
        fixtures.web_aliases
    };
    let default = if order == 0 {
        0
    } else {
        1
    };
    let certificate_map = IdentityCertificateMap {
        credentials: credentials,
        bindings: bindings,
        default: default,
    };
    verify_identity_order_context(bundle, ca, order, fixtures, certificate_map);
}

fn verify_identity_order_context(bundle: i64, ca: const u8[:], order: i64,
    fixtures: IdentityFixtureSet, certificate_map: IdentityCertificateMap) {
    let noncarrier_default = if order == 0 {
        1
    } else {
        0
    };
    let noncarrier = IdentityCertificateMap {
        credentials: certificate_map.credentials,
        bindings: certificate_map.bindings,
        default: noncarrier_default,
    };
    let files = fixtures.files;
    verify_identity_noncarrier(
        IdentityWireContext {
            bundle: bundle,
            context: 0,
            ca: ca,
            order: order,
            tls_versions: fixtures.tls_versions,
        },
        noncarrier,
        files,
    );
    let context, error = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: certificate_map.credentials,
            bindings: certificate_map.bindings,
            default: certificate_map.default,
        }, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    defer silly_tls::free_context(context);
    let wire = IdentityWireContext {
        bundle: bundle,
        context: context.handle,
        ca: ca,
        order: order,
        tls_versions: fixtures.tls_versions,
    };
    verify_identity_api_selection(wire, files);
    verify_identity_web(wire, files);
}

fn verify_identity_noncarrier(wire: IdentityWireContext,
    certificate_map: IdentityCertificateMap, files: IdentityFiles) {
    let context, error = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: certificate_map.credentials,
            bindings: certificate_map.bindings,
            default: certificate_map.default,
        }, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    defer silly_tls::free_context(context);
    var noncarrier_wire = wire;
    noncarrier_wire.context = context.handle;
    for tls_version in wire.tls_versions {
        verify_identity_family(IdentityFamilyProbe {
                wire: noncarrier_wire,
                host: "api.silly.test",
                tls_version: tls_version,
                family: 1,
                leaf: files.rsa_leaf,
                issuer: files.rsa_issuer,
                label: "api_noncarrier",
                replay: false,
            });
        verify_identity_family(IdentityFamilyProbe {
                wire: noncarrier_wire,
                host: "api.silly.test",
                tls_version: tls_version,
                family: 2,
                leaf: files.ec_leaf,
                issuer: files.ec_issuer,
                label: "api_noncarrier",
                replay: false,
            });
    }
    print("identity api non-carrier passed: member_order=", wire.order);
}

fn verify_identity_wire(bundle: i64, certs_dir: const u8[:]) {
    var rsa_leaf: u8[>..] = [];
    var rsa_issuer: u8[>..] = [];
    var ec_leaf: u8[>..] = [];
    var ec_issuer: u8[>..] = [];
    var web_leaf: u8[>..] = [];
    var web_issuer: u8[>..] = [];
    assert(read_file(str(certs_dir, "/e2-api-rsa.sha256"), rsa_leaf));
    assert(read_file(str(certs_dir, "/e2-api-rsa-issuer.sha256"), rsa_issuer));
    assert(read_file(str(certs_dir, "/e2-api-ec.sha256"), ec_leaf));
    assert(read_file(str(certs_dir, "/e2-api-ec-issuer.sha256"), ec_issuer));
    assert(read_file(str(certs_dir, "/e2-web-rsa.sha256"), web_leaf));
    assert(read_file(str(certs_dir, "/e2-web-rsa-issuer.sha256"), web_issuer));
    let files = IdentityFiles {
        rsa_leaf: rsa_leaf,
        rsa_issuer: rsa_issuer,
        ec_leaf: ec_leaf,
        ec_issuer: ec_issuer,
        web_leaf: web_leaf,
        web_issuer: web_issuer,
    };
    let rsa_chain = str(certs_dir, "/e2-api-rsa-chain.pem");
    let rsa_key = str(certs_dir, "/e2-api-rsa.key");
    let ec_chain = str(certs_dir, "/e2-api-ec-chain.pem");
    let ec_key = str(certs_dir, "/e2-api-ec.key");
    let web_chain = str(certs_dir, "/e2-web-rsa-chain.pem");
    let web_key = str(certs_dir, "/e2-web-rsa.key");
    let paths = IdentityWirePaths {
        rsa_chain: rsa_chain,
        rsa_key: rsa_key,
        ec_chain: ec_chain,
        ec_key: ec_key,
        web_chain: web_chain,
        web_key: web_key,
    };
    let fixtures = identity_fixture_set(paths, files);
    let ca = str(certs_dir, "/ca.pem");
    verify_identity_order(bundle, ca, 0, fixtures);
    verify_identity_order(bundle, ca, 1, fixtures);
}

struct IdentityWirePaths {
    rsa_chain: const u8[:],
    rsa_key: const u8[:],
    ec_chain: const u8[:],
    ec_key: const u8[:],
    web_chain: const u8[:],
    web_key: const u8[:],
}

fn identity_fixture_set(paths: IdentityWirePaths, files: IdentityFiles) -> IdentityFixtureSet {
    let rsa = silly_tls::CredentialPair {
        chain: paths.rsa_chain,
        key: paths.rsa_key,
    };
    let ec = silly_tls::CredentialPair {
        chain: paths.ec_chain,
        key: paths.ec_key,
    };
    let web = silly_tls::CredentialPair {
        chain: paths.web_chain,
        key: paths.web_key,
    };
    let aliases: silly_tls::Binding[3] = [
        silly_tls::Binding {
            name: "api.silly.test",
            certificate: 0
        },
        silly_tls::Binding {
            name: "alt.silly.test",
            certificate: 0
        },
        silly_tls::Binding {
            name: "web.silly.test",
            certificate: 1
        },
    ];
    let web_aliases: silly_tls::Binding[3] = [
        silly_tls::Binding {
            name: "api.silly.test",
            certificate: 1
        },
        silly_tls::Binding {
            name: "alt.silly.test",
            certificate: 1
        },
        silly_tls::Binding {
            name: "web.silly.test",
            certificate: 0
        },
    ];
    return IdentityFixtureSet {
        rsa: rsa,
        ec: ec,
        web: web,
        aliases: aliases,
        web_aliases: web_aliases,
        tls_versions: [0x0303, 0x0304],
        files: files,
    };
}
