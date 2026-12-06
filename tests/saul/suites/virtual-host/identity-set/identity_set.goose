namespace virtual_host_identity_set;

import identity_set_replay from "./identity_set_replay";
import identity_set_wire from "./identity_set_wire";

import tls.tls;

struct IdentityCertificatePaths {
    rsa_chain: const u8[:],
    rsa_key: const u8[:],
    ec_chain: const u8[:],
    ec_key: const u8[:],
    rsa_bad_key: const u8[:],
}

fn verify_identity_sets(bundle: i64, choice_bundle: i64, certs_dir: const u8[:]) {
    let rsa_chain = str(certs_dir, "/identity-rsa-chain.pem");
    let rsa_key = str(certs_dir, "/identity-rsa.key");
    let ec_chain = str(certs_dir, "/identity-ec-chain.pem");
    let ec_key = str(certs_dir, "/identity-ec.key");
    let rsa_bad_key = str(certs_dir, "/api.key");
    let paths = IdentityCertificatePaths {
        rsa_chain: rsa_chain,
        rsa_key: rsa_key,
        ec_chain: ec_chain,
        ec_key: ec_key,
        rsa_bad_key: rsa_bad_key,
    };
    verify_valid_identity_case(bundle, paths);
    verify_duplicate_identity_case(bundle, paths);
    verify_bad_alternate_identity_case(bundle, paths);
    verify_bad_primary_identity_case(bundle, paths);
    verify_identity_wire(choice_bundle, certs_dir);
}

fn verify_valid_identity_case(bundle: i64, paths: IdentityCertificatePaths) {
    let alternates: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: paths.ec_chain,
            key: paths.ec_key,
        }];
    let cert = silly_tls::Certificate {
        chain: paths.rsa_chain,
        key: paths.rsa_key,
        alternate_pairs: alternates,
    };
    replay_case(IdentityReplayCase {
            bundle: bundle,
            label: "identity_rsa_ec_valid",
            cert: cert,
            member_count: 2,
            primary_family: 1,
            alternate_family: 2,
            expected_field: silly_tls::PolicyField.None,
            expected_index: -1,
            expected_member: -1,
        });
}

fn verify_duplicate_identity_case(bundle: i64, paths: IdentityCertificatePaths) {
    let alternates: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: paths.rsa_chain,
            key: paths.rsa_key,
        }];
    let cert = silly_tls::Certificate {
        chain: paths.rsa_chain,
        key: paths.rsa_key,
        alternate_pairs: alternates,
    };
    replay_case(IdentityReplayCase {
            bundle: bundle,
            label: "identity_duplicate_family",
            cert: cert,
            member_count: 2,
            primary_family: 1,
            alternate_family: 1,
            expected_field: silly_tls::PolicyField.Limit,
            expected_index: 0,
            expected_member: 1,
        });
}

fn verify_bad_alternate_identity_case(bundle: i64, paths: IdentityCertificatePaths) {
    let alternates: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: paths.ec_chain,
            key: paths.rsa_key,
        }];
    let cert = silly_tls::Certificate {
        chain: paths.rsa_chain,
        key: paths.rsa_key,
        alternate_pairs: alternates,
    };
    replay_case(IdentityReplayCase {
            bundle: bundle,
            label: "identity_bad_alternate",
            cert: cert,
            member_count: 2,
            primary_family: 1,
            alternate_family: 2,
            expected_field: silly_tls::PolicyField.Credential,
            expected_index: 0,
            expected_member: 1,
        });
}

fn verify_bad_primary_identity_case(bundle: i64, paths: IdentityCertificatePaths) {
    let alternates: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
            chain: paths.ec_chain,
            key: paths.ec_key,
        }];
    let cert = silly_tls::Certificate {
        chain: paths.rsa_chain,
        key: paths.rsa_bad_key,
        alternate_pairs: alternates,
    };
    replay_case(IdentityReplayCase {
            bundle: bundle,
            label: "identity_bad_primary",
            cert: cert,
            member_count: 2,
            primary_family: 1,
            alternate_family: 2,
            expected_field: silly_tls::PolicyField.Credential,
            expected_index: 0,
            expected_member: 0,
        });
}
