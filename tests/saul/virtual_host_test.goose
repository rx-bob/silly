// Replay VirtualHost and SniSelection Saul models against Silly and its TLS provider.
//
// Kernel-proved properties (VirtualHost.laws.saul, SniSelection.laws.saul):
// - Algebraic & state-machine laws over declared domains: exact > longest-suffix
//   wildcard precedence, explicit-port tie-breaking, listener isolation, order
//   independence of winning scope, plan admissibility (no conflicting/duplicate/
//   malformed/unknown bindings), explicit-default vs. no-default SNI fallback,
//   keep-alive reset, and decoupling of HTTP host selection from TLS SNI.
//
// Production-replay sampled properties (this binary & verify-virtual-hosts.sh):
// - Concrete byte/URI/Host/IPv6 authority parsing and DNS normalization,
//   native OpenSSL SNI callback & SSL_set_SSL_CTX peer leaf selection,
//   body_admission & request-local per-host body limits (200 vs 413),
//   keep-alive connection reset, and 400/404/421 HTTP status behavior.
namespace virtual_host_test;

import quill from "../../vendors/quill";
import saul from "../../../saul.goose";
import silly from "../../";
import tls from "../../tls";
import tls_hosts from "../../tls/hosts";

import.virtual_host_plans;
import.virtual_host_replay;
import.virtual_host_requests;
import.virtual_host_sni;
import.virtual_host_identity_set;
import.virtual_host_rpk;

fn::main() {
    let argv = args();
    if argv.len < 2 {
        print("usage: virtual_host_test <certs-dir>");
        assert(false);
    }
    let certs_dir = argv[1];

    var vhost_laws: u8[>..] = [];
    var vhost_proof: u8[>..] = [];
    assert(read_file("tests/saul/VirtualHost.laws.saul", vhost_laws));
    assert(read_file("tests/saul/VirtualHost.proof.saul", vhost_proof));

    var reply: u8[>..] = [];
    var vhost_cfg = saul::Configuration {
        machine: "VirtualHostRequest",
        laws_name: "VirtualHost.laws.saul",
        laws: vhost_laws,
        has_proof: true,
        proof_name: "VirtualHost.proof.saul",
        proof: vhost_proof,
    };
    let vhost_bundle, vhost_code = saul::open(vhost_cfg, reply);
    if vhost_code != 0 {
        print("failed to open VirtualHost bundle: ", reply);
        assert(false);
    }
    defer saul::bundle_free(vhost_bundle);

    virtual_host_plans::verify_vhost_plans(vhost_bundle);
    virtual_host_replay::verify_vhost_selectors(vhost_bundle);
    virtual_host_requests::verify_vhost_requests(vhost_bundle);

    var sni_laws: u8[>..] = [];
    var sni_proof: u8[>..] = [];
    assert(read_file("tests/saul/SniSelection.laws.saul", sni_laws));
    assert(read_file("tests/saul/SniSelection.proof.saul", sni_proof));

    reply.clear();
    var sni_cfg = saul::Configuration {
        machine: "SniSelection",
        laws_name: "SniSelection.laws.saul",
        laws: sni_laws,
        has_proof: true,
        proof_name: "SniSelection.proof.saul",
        proof: sni_proof,
    };
    let sni_bundle, sni_code = saul::open(sni_cfg, reply);
    if sni_code != 0 {
        print("failed to open SniSelection bundle: ", reply);
        assert(false);
    }
    defer saul::bundle_free(sni_bundle);

    virtual_host_sni::verify_sni_plans(sni_bundle, certs_dir);
    virtual_host_sni::verify_sni_selections(sni_bundle, certs_dir);

    var identity_laws: u8[>..] = [];
    var identity_proof: u8[>..] = [];
    assert(read_file("tests/saul/TlsIdentitySet.laws.saul", identity_laws));
    assert(read_file("tests/saul/TlsIdentitySet.proof.saul", identity_proof));
    reply.clear();
    var identity_cfg = saul::Configuration {
        machine: "TlsIdentitySet",
        laws_name: "TlsIdentitySet.laws.saul",
        laws: identity_laws,
        has_proof: true,
        proof_name: "TlsIdentitySet.proof.saul",
        proof: identity_proof,
    };
    let identity_bundle, identity_code = saul::open(identity_cfg, reply);
    if identity_code != 0 {
        print("failed to open TlsIdentitySet bundle: ", reply);
        assert(false);
    }
    defer saul::bundle_free(identity_bundle);
    var rpk_laws: u8[>..] = [];
    var rpk_proof: u8[>..] = [];
    assert(read_file("tests/saul/TlsRawPublicKey.laws.saul", rpk_laws));
    assert(read_file("tests/saul/TlsRawPublicKey.proof.saul", rpk_proof));
    reply.clear();
    var rpk_cfg = saul::Configuration {
        machine: "TlsRawPublicKey",
        laws_name: "TlsRawPublicKey.laws.saul",
        laws: rpk_laws,
        has_proof: true,
        proof_name: "TlsRawPublicKey.proof.saul",
        proof: rpk_proof,
    };
    let rpk_bundle, rpk_code = saul::open(rpk_cfg, reply);
    if rpk_code != 0 {
        print("failed to open TlsRawPublicKey bundle: ", reply);
        assert(false);
    }
    defer saul::bundle_free(rpk_bundle);
    var choice_cfg = saul::Configuration {
        machine: "TlsIdentityChoice",
        laws_name: "TlsIdentitySet.laws.saul",
        laws: identity_laws,
        has_proof: true,
        proof_name: "TlsIdentitySet.proof.saul",
        proof: identity_proof,
    };
    let choice_bundle, choice_code = saul::open(choice_cfg, reply);
    if choice_code != 0 {
        print("failed to open TlsIdentityChoice bundle: ", reply);
        assert(false);
    }
    defer saul::bundle_free(choice_bundle);
    virtual_host_identity_set::verify_identity_sets(identity_bundle, choice_bundle, certs_dir);

    var mixed_laws: u8[>..] = [];
    var mixed_proof: u8[>..] = [];
    assert(read_file("tests/saul/TlsMixedRpk.laws.saul", mixed_laws));
    assert(read_file("tests/saul/TlsMixedRpk.proof.saul", mixed_proof));
    reply.clear();
    var mixed_cfg = saul::Configuration {
        machine: "TlsMixedRpk",
        laws_name: "TlsMixedRpk.laws.saul",
        laws: mixed_laws,
        has_proof: true,
        proof_name: "TlsMixedRpk.proof.saul",
        proof: mixed_proof,
    };
    let mixed_bundle, mixed_code = saul::open(mixed_cfg, reply);
    if mixed_code != 0 {
        print("failed to open TlsMixedRpk bundle: ", reply);
        assert(false);
    }
    defer saul::bundle_free(mixed_bundle);
    virtual_host_rpk::verify_rpk(rpk_bundle, mixed_bundle, certs_dir);
    print("virtual host, sni and tls identity replay passed");
}
