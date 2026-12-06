// Replay TlsIdentitySet preparation against native RSA/EC chain loading.
namespace virtual_host_identity_set;

import saul from "../../../saul.goose";
import tls from "../../tls";
import.virtual_host_replay;

extern fn vh_tls_probe_identity(context_handle: i64, ca_path: const u8[:], host: const u8[:],
    tls_version: i32, sigalgs: const u8[:], expected_leaf_sha256: const u8[:],
    expected_intermediate_sha256: const u8[:]) -> i64;

struct IdentityState {
    configured: bool = false,
    member_count: i64 = 0,
    primary_family: i64 = 0,
    alternate_family: i64 = 0,
    primary_loaded: bool = false,
    alternate_loaded: bool = false,
    load_failed: bool = false,
    failing_member: i64 = 0,
    published: bool = false,
}

fn state_json(state: IdentityState) -> u8[>..] {
    return str("{\"configured\":", virtual_host_replay::bool_text(state.configured),
        ",\"member_count\":", state.member_count,
        ",\"primary_family\":", state.primary_family,
        ",\"alternate_family\":", state.alternate_family,
        ",\"primary_loaded\":", virtual_host_replay::bool_text(state.primary_loaded),
        ",\"alternate_loaded\":", virtual_host_replay::bool_text(state.alternate_loaded),
        ",\"load_failed\":", virtual_host_replay::bool_text(state.load_failed),
        ",\"failing_member\":", state.failing_member,
        ",\"published\":", virtual_host_replay::bool_text(state.published), "}");
}

fn replay_case(bundle: i64, label: const u8[:], cert: silly_tls::Certificate,
    member_count: i64, primary_family: i64, alternate_family: i64,
    expected_field: silly_tls::PolicyField, expected_index: i64, expected_member: i64) {
    let replay = saul::replay_start(bundle, "TlsIdentitySet");
    assert(replay != 0);
    defer saul::replay_free(replay);

    var state = IdentityState {
    };
    virtual_host_replay::begin_init(replay, label, "[]", state_json(state));
    virtual_host_replay::step_action(replay, label, "configure",
        str(member_count, ",", primary_family, ",", alternate_family), state_json(IdentityState {
            configured: true,
            member_count: member_count,
            primary_family: primary_family,
            alternate_family: alternate_family,
            ..
        }));

    let bindings: silly_tls::Binding[1] = [silly_tls::Binding {
        name: "identity.example.com",
        certificate: 0,
    }];
    var ctx, error = silly_tls::prepare_certificates(silly_tls::Certificates {
        credentials: [cert],
        bindings: bindings,
        default: -1,
    }, silly_tls::Policy {
    });
    defer silly_tls::free_context(ctx);
    assert(error.field == expected_field);
    assert(error.index == expected_index);
    assert(error.detail == expected_member);

    let primary_ok = !(error.field == silly_tls::PolicyField.Credential && error.detail == 0);
    state = IdentityState {
        configured: true,
        member_count: member_count,
        primary_family: primary_family,
        alternate_family: alternate_family,
        primary_loaded: primary_ok,
        load_failed: !primary_ok,
        failing_member: 0,
        ..
    };
    virtual_host_replay::step_action(replay, label, "load_primary",
        virtual_host_replay::bool_text(primary_ok), state_json(state));

    if member_count == 2 && primary_ok && primary_family != alternate_family {
        let alternate_ok = error.field == silly_tls::PolicyField.None;
        state.alternate_loaded = alternate_ok;
        state.load_failed = !alternate_ok;
        state.failing_member = 1;
        virtual_host_replay::step_action(replay, label, "load_alternate",
            virtual_host_replay::bool_text(alternate_ok), state_json(state));
    }

    if error.field == silly_tls::PolicyField.None {
        state.published = true;
        virtual_host_replay::step_action(replay, label, "publish", "", state_json(state));
        assert(ctx.handle != 0);
    } else {
        virtual_host_replay::step_action(replay, label, "reject_preparation", "",
            state_json(state));
        assert(ctx.handle == 0);
    }
    print("identity set case passed: ", label);
}

fn verify_identity_sets(bundle: i64, choice_bundle: i64, certs_dir: const u8[:]) {
    let rsa_chain = str(certs_dir, "/identity-rsa-chain.pem");
    let rsa_key = str(certs_dir, "/identity-rsa.key");
    let ec_chain = str(certs_dir, "/identity-ec-chain.pem");
    let ec_key = str(certs_dir, "/identity-ec.key");
    let rsa_bad_key = str(certs_dir, "/api.key");

    let rsa_ec: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
        chain: ec_chain,
        key: ec_key,
    }];
    replay_case(bundle, "identity_rsa_ec_valid", silly_tls::Certificate {
        chain: rsa_chain,
        key: rsa_key,
        alternate_pairs: rsa_ec,
    }, 2, 1, 2, silly_tls::PolicyField.None, -1, -1);

    let ec_rsa: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
        chain: rsa_chain,
        key: rsa_key,
    }];
    replay_case(bundle, "identity_duplicate_family", silly_tls::Certificate {
        chain: rsa_chain,
        key: rsa_key,
        alternate_pairs: ec_rsa,
    }, 2, 1, 1, silly_tls::PolicyField.Limit, 0, 1);

    let bad_ec: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
        chain: ec_chain,
        key: rsa_key,
    }];
    replay_case(bundle, "identity_bad_alternate", silly_tls::Certificate {
        chain: rsa_chain,
        key: rsa_key,
        alternate_pairs: bad_ec,
    }, 2, 1, 2, silly_tls::PolicyField.Credential, 0, 1);

    replay_case(bundle, "identity_bad_primary", silly_tls::Certificate {
        chain: rsa_chain,
        key: rsa_bad_key,
        alternate_pairs: rsa_ec,
    }, 2, 1, 2, silly_tls::PolicyField.Credential, 0, 0);

    verify_identity_wire(choice_bundle, certs_dir);
}

fn replay_choice(bundle: i64, label: const u8[:], selected: i64, peer: i64,
    listener: i64, observed: i64) {
    let replay = saul::replay_start(bundle, "TlsIdentityChoice");
    assert(replay != 0);
    defer saul::replay_free(replay);
    let compatible = (selected == 1 || selected == 3) && (peer == 1 || peer == 3) && (listener == 1 || listener == 3)
        || (selected == 2 || selected == 3) && (peer == 2 || peer == 3) && (listener == 2 || listener == 3);
    let success = observed == 1 || observed == 2;
    virtual_host_replay::begin_init(replay, label, "[]",
        "{\"selected_set\":0,\"peer_families\":0,\"listener_families\":0,\"observed_family\":0,\"handshake_ok\":false}");
    virtual_host_replay::step_action(replay, label, "configure_choice", str(selected, ",", peer, ",", listener),
        str("{\"selected_set\":", selected, ",\"peer_families\":", peer,
            ",\"listener_families\":", listener, ",\"observed_family\":0,\"handshake_ok\":false}"));
    if success {
        assert(compatible && (selected == 3 || observed == selected));
        let action = if observed == 1 { "choose_rsa" } else { "choose_ec" };
        virtual_host_replay::step_action(replay, label, action, "",
            str("{\"selected_set\":", selected,
                ",\"peer_families\":", peer, ",\"listener_families\":", listener,
                ",\"observed_family\":", observed, ",\"handshake_ok\":true}"));
    } else {
        assert(!compatible && observed == 0);
        virtual_host_replay::step_action(replay, label, "refuse_choice", "",
            str("{\"selected_set\":", selected, ",\"peer_families\":", peer,
                ",\"listener_families\":", listener, ",\"observed_family\":0,\"handshake_ok\":false}"));
    }
    print("identity choice replay passed: ", label, " family=", observed);
}

fn assert_probe_outcome(label: const u8[:], observed: i64, expected: i64) {
    if observed == -1 {
        print("TLS probe setup error: ", label);
        assert(false);
    }
    if observed == -2 {
        print("TLS probe had an unrelated handshake, verification, or wire failure: ", label);
        assert(false);
    }
    assert(observed == expected);
}

fn verify_identity_wire(bundle: i64, certs_dir: const u8[:]) {
    let ca = str(certs_dir, "/ca.pem");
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
    let rsa_chain = str(certs_dir, "/e2-api-rsa-chain.pem");
    let rsa_key = str(certs_dir, "/e2-api-rsa.key");
    let ec_chain = str(certs_dir, "/e2-api-ec-chain.pem");
    let ec_key = str(certs_dir, "/e2-api-ec.key");
    let web_chain = str(certs_dir, "/e2-web-rsa-chain.pem");
    let web_key = str(certs_dir, "/e2-web-rsa.key");
    let rsa = silly_tls::CredentialPair {
        chain: rsa_chain,
        key: rsa_key,
    };
    let ec = silly_tls::CredentialPair {
        chain: ec_chain,
        key: ec_key,
    };
    let web = silly_tls::CredentialPair {
        chain: web_chain,
        key: web_key,
    };
    let aliases: silly_tls::Binding[3] = [
        silly_tls::Binding { name: "api.silly.test", certificate: 0 },
        silly_tls::Binding { name: "alt.silly.test", certificate: 0 },
        silly_tls::Binding { name: "web.silly.test", certificate: 1 },
    ];
    let web_aliases: silly_tls::Binding[3] = [
        silly_tls::Binding { name: "api.silly.test", certificate: 1 },
        silly_tls::Binding { name: "alt.silly.test", certificate: 1 },
        silly_tls::Binding { name: "web.silly.test", certificate: 0 },
    ];
    let rsa_ec: silly_tls::CredentialPair[1] = [ec];
    let ec_rsa: silly_tls::CredentialPair[1] = [rsa];
    let orders: i64[2] = [0, 1];
    let tls_versions: i32[2] = [0x0303, 0x0304];
    for order in orders {
        let api = if order == 0 {
            silly_tls::Certificate { chain: rsa.chain, key: rsa.key, alternate_pairs: rsa_ec }
        } else {
            silly_tls::Certificate { chain: ec.chain, key: ec.key, alternate_pairs: ec_rsa }
        };
        let credentials: silly_tls::Certificate[2] = if order == 0 {
            [api, silly_tls::Certificate { chain: web.chain, key: web.key }]
        } else {
            [silly_tls::Certificate { chain: web.chain, key: web.key }, api]
        };
        let binds = if order == 0 { aliases } else { web_aliases };
        let api_default = if order == 0 { 0 } else { 1 };
        let api_noncarrier_default = if order == 0 { 1 } else { 0 };
        let noncarrier_ctx, noncarrier_err = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials, bindings: binds, default: api_noncarrier_default,
        }, silly_tls::Policy { });
        assert(noncarrier_err.field == silly_tls::PolicyField.None && noncarrier_ctx.handle != 0);
        defer silly_tls::free_context(noncarrier_ctx);
        for tls_version in tls_versions {
            for family in [1, 2] {
                let sigalgs = if family == 1 { "rsa_pss_rsae_sha256" } else { "ecdsa_secp256r1_sha256" };
                let observed = if family == 1 {
                    vh_tls_probe_identity(noncarrier_ctx.handle, ca, "api.silly.test", tls_version,
                        sigalgs, rsa_leaf, rsa_issuer)
                } else {
                    vh_tls_probe_identity(noncarrier_ctx.handle, ca, "api.silly.test", tls_version,
                        sigalgs, ec_leaf, ec_issuer)
                };
                assert_probe_outcome(str("api_noncarrier_order", order, "_v", tls_version, "_family", family), observed, family);
            }
        }
        print("identity api non-carrier passed: member_order=", order);
        let ctx, err = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials, bindings: binds, default: api_default,
        }, silly_tls::Policy { });
        assert(err.field == silly_tls::PolicyField.None && ctx.handle != 0);
        defer silly_tls::free_context(ctx);
        let api_mask = 3;
        for tls_version in tls_versions {
            for family in [1, 2] {
                let sigalgs = if family == 1 { "rsa_pss_rsae_sha256" } else { "ecdsa_secp256r1_sha256" };
                let observed = if family == 1 {
                    vh_tls_probe_identity(ctx.handle, ca, "api.silly.test", tls_version,
                        sigalgs, rsa_leaf, rsa_issuer)
                } else {
                    vh_tls_probe_identity(ctx.handle, ca, "api.silly.test", tls_version,
                        sigalgs, ec_leaf, ec_issuer)
                };
                assert_probe_outcome(str("api_order", order, "_v", tls_version, "_family", family), observed, family);
                replay_choice(bundle, str("api_order", order, "_v", tls_version, "_family", family),
                    api_mask, family, 3, observed);
                let alias_observed = if family == 1 {
                    vh_tls_probe_identity(ctx.handle, ca, "alt.silly.test", tls_version,
                        sigalgs, rsa_leaf, rsa_issuer)
                } else {
                    vh_tls_probe_identity(ctx.handle, ca, "alt.silly.test", tls_version,
                        sigalgs, ec_leaf, ec_issuer)
                };
                assert_probe_outcome(str("alias_order", order, "_v", tls_version, "_family", family), alias_observed, family);
            }
            let dual_observed = vh_tls_probe_identity(ctx.handle, ca, "api.silly.test", tls_version,
                "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256", "", "");
            if dual_observed == -1 || dual_observed == -2 {
                assert_probe_outcome(str("api_dual_order", order, "_v", tls_version), dual_observed, 1);
            }
            assert(dual_observed == 1 || dual_observed == 2);
            replay_choice(bundle, str("api_dual_order", order, "_v", tls_version),
                api_mask, 3, 3, dual_observed);
            replay_choice(bundle, str("api_dual_allowed_rsa_order", order, "_v", tls_version),
                api_mask, 3, 3, 1);
            replay_choice(bundle, str("api_dual_allowed_ec_order", order, "_v", tls_version),
                api_mask, 3, 3, 2);
            replay_choice(bundle, str("rsa_singleton_allowed_order", order, "_v", tls_version),
                1, 1, 3, 1);
            replay_choice(bundle, str("rsa_singleton_excludes_ec_order", order, "_v", tls_version),
                1, 2, 3, 0);
            replay_choice(bundle, str("ec_singleton_allowed_order", order, "_v", tls_version),
                2, 2, 3, 2);
            replay_choice(bundle, str("ec_singleton_excludes_rsa_order", order, "_v", tls_version),
                2, 1, 3, 0);
        }
        let web_observed = vh_tls_probe_identity(ctx.handle, ca, "web.silly.test", 0x0303,
            "rsa_pss_rsae_sha256", web_leaf, web_issuer);
        if web_observed != 1 {
            print("production mismatch web_rsa_baseline order=", order, " observed=", web_observed);
            assert(false);
        }
        replay_choice(bundle, str("web_rsa_order", order), 1, 1, 3, web_observed);
        let unrelated = vh_tls_probe_identity(ctx.handle, ca, "wrong.silly.test", 0x0303,
            "rsa_pss_rsae_sha256", web_leaf, web_issuer);
        assert(unrelated == -2);
        print("identity unrelated verification failure distinguished: order=", order);

        let incompatible = vh_tls_probe_identity(ctx.handle, ca, "web.silly.test", 0x0304,
            "ecdsa_secp256r1_sha256", "", "");
        if incompatible == -1 || incompatible == -2 {
            assert_probe_outcome(str("web_no_cross_set_order", order), incompatible, 0);
        }
        assert(incompatible == -3);
        replay_choice(bundle, str("web_no_cross_set_order", order), 1, 2, 3, 0);
        print("identity wire matrix passed: member_order=", order);
    }
}
