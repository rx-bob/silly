namespace virtual_host_test;

import identity_set from "./identity-set";
import identity_set_replay from "./identity-set/identity_set_replay";
import identity_set_wire from "./identity-set/identity_set_wire";
import overflow from "./sni/sni_projection_verify/overflow";
import plans from "./virtual-host/plans";
import quill from "../../../../vendors/quill";
import replay from "../../tls/mixed-rpk";
import requests from "./virtual-host/requests";
import rpk from "./rpk";
import rpk_state from "./rpk/rpk_state";
import rpk_verify from "./rpk/rpk_verify";
import rpk_verify_mixed from "./rpk/rpk_verify_mixed";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import sni from "./sni";
import sni_handshakes from "./sni/sni_handshakes";
import sni_plans from "./sni/sni_plans";
import sni_projection from "./sni/sni_projection";
import sni_projection_verify from "./sni/sni_projection_verify";
import sni_selection from "./sni/sni_selection";
import sni_types from "./sni/sni_types";
import subject from "../../tls/raw-public-key";
import tls from "../../../../packages/tls";
import tls_identity_set_replay from "../../tls/identity-set";
import tls_sni_selection_replay from "../../tls/sni-selection";
import virtual_host_replay from "./virtual-host/replay";
import virtual_host_replay_binding from "../../routing/virtual-host";

import os;
import std;

fn open_bundle(reply: u8[>..]&, machine: const u8[:], laws_name: const u8[:],
    proof_name: const u8[:]) -> i64 {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file(str("laws/", laws_name, ".laws.saul"), laws));
    assert(read_file(str("proofs/", proof_name, ".proof.saul"), proof));
    reply.clear();
    let laws_path = str(laws_name, ".laws.saul");
    let proof_path = str(proof_name, ".proof.saul");
    let config = saul::Configuration {
        machine: machine,
        laws_name: laws_path,
        laws: laws,
        has_proof: true,
        proof_name: proof_path,
        proof: proof,
    };
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print("failed to open ", machine, " bundle: ", reply);
        assert(false);
    }
    return bundle;
}

fn verify_vhost_bundle(reply: u8[>..]&) {
    let bundle = open_bundle(reply, "VirtualHostRequest",
        "routing/virtual-host/VirtualHost", "routing/virtual-host/VirtualHost");
    defer saul::bundle_free(bundle);
    virtual_host_replay_binding::run(bundle);
}

fn verify_sni_bundle(reply: u8[>..]&, certs_dir: const u8[:]) {
    let bundle = open_bundle(reply, "SniSelection",
        "tls/sni-selection/SniSelection", "tls/sni-selection/SniSelection");
    defer saul::bundle_free(bundle);
    tls_sni_selection_replay::run(bundle, certs_dir);
}

fn verify_identity_bundle(reply: u8[>..]&, certs_dir: const u8[:]) {
    let identity_bundle = open_bundle(reply, "TlsIdentitySet",
        "tls/identity-set/TlsIdentitySet", "tls/identity-set/TlsIdentitySet");
    defer saul::bundle_free(identity_bundle);
    let choice_bundle = open_bundle(reply, "TlsIdentityChoice",
        "tls/identity-set/TlsIdentitySet", "tls/identity-set/TlsIdentitySet");
    defer saul::bundle_free(choice_bundle);
    tls_identity_set_replay::run(identity_bundle, choice_bundle, certs_dir);
}

fn verify_rpk_bundle(reply: u8[>..]&, certs_dir: const u8[:]) {
    let rpk_bundle = open_bundle(reply, "TlsRawPublicKey",
        "tls/raw-public-key/TlsRawPublicKey", "tls/raw-public-key/TlsRawPublicKey");
    defer saul::bundle_free(rpk_bundle);
    let mixed_bundle = open_bundle(reply, "TlsMixedRpk",
        "tls/mixed-rpk/TlsMixedRpk", "tls/mixed-rpk/TlsMixedRpk");
    defer saul::bundle_free(mixed_bundle);
    tls_mixed_rpk_replay::run(rpk_bundle, mixed_bundle, certs_dir);
}

fn::main() {
    let argv = args();
    if argv.len < 2 {
        print("usage: virtual_host_test <certs-dir>");
        assert(false);
    }
    var reply: u8[>..] = [];
    virtual_host_test::verify_vhost_bundle(reply);
    virtual_host_test::verify_sni_bundle(reply, argv[1]);
    virtual_host_test::verify_identity_bundle(reply, argv[1]);
    virtual_host_test::verify_rpk_bundle(reply, argv[1]);
    print("virtual host, sni and tls identity replay passed");
}
