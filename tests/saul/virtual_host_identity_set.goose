// Replay TlsIdentitySet preparation against native RSA/EC chain loading.
namespace virtual_host_identity_set;

import saul from "../../../saul.goose";
import tls from "../../tls";
import.virtual_host_replay;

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

fn verify_identity_sets(bundle: i64, certs_dir: const u8[:]) {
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
}
