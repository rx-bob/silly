namespace virtual_host_rpk;

import rpk_state from "../rpk_state";

import tls.tls;

struct MixedInputs {
    bundle: i64,
    mixed_bundle: i64,
    context: i64,
    expected_key: const u8[:],
    wrong_key: const u8[:],
    ca_path: const u8[:],
    raw_first: bool,
    rpk_request: const u8[:],
    x509_request: const u8[:],
}

fn mixed_probe_input(inputs: MixedInputs, rpk_sni: const u8[:],
    x509_sni: const u8[:], version: i64) -> MixedProbeInput {
    return MixedProbeInput {
        context: inputs.context,
        expected_key: inputs.expected_key,
        wrong_key: inputs.wrong_key,
        ca_path: inputs.ca_path,
        rpk_sni: rpk_sni,
        x509_sni: x509_sni,
        rpk_request: inputs.rpk_request,
        x509_request: inputs.x509_request,
        version: version,
        offer_x509: 0,
        use_wrong_pin: 0,
        release_published_context: 0,
    };
}

fn verify_mixed_interleaving(inputs: MixedInputs) {
    for version in[12, 13] {
        var observed = MixedObservation {
        };
        let probe = mixed_probe_input(inputs, "rpk.example.com", "api.example.com", version);
        let result = probe_mixed_interleaved(probe, observed);
        replay_mixed_interleaving(inputs.mixed_bundle,
            str("mixed_interleaved_raw_first_", inputs.raw_first, "_tls_", version), observed,
            inputs.raw_first);
        if result != 1 {
            print("interleaved mixed map failed: raw_first=", inputs.raw_first, " TLS=", version,
                " RPK peer=", observed.rpk_peer, " pin=", observed.rpk_pin_match,
                " verify=", observed.rpk_verify_ok, " alert=", observed.rpk_alert_description,
                " side=", observed.rpk_failure_side, " server_result=", observed.rpk_server_result,
                " client_error=", observed.rpk_ssl_error,
                " X.509 verify=", observed.x509_verify_ok,
                " hostname=", observed.x509_hostname_ok);
            assert(false);
        }
        print("interleaved mixed RPK/X.509 passed: raw_first=", inputs.raw_first, " TLS=", version,
            " ALPN=http/1.1 RPK Host=api.example.com X.509 Host=rpk.example.com");
    }
}

fn verify_released_mixed_context(inputs: MixedInputs,
    credentials: silly_tls::Certificate[2], names: silly_tls::Binding[2]) {
    var context, error = silly_tls::prepare_certificates(
        silly_tls::Certificates {
            credentials: credentials,
            bindings: names,
            default: 0
        },
        silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    var observed = MixedObservation {
    };
    var probe = mixed_probe_input(inputs, "rpk.example.com", "api.example.com", 13);
    probe.context = context.handle;
    probe.release_published_context = 1;
    let result = probe_mixed_interleaved(probe, observed);
    context.handle = 0;
    replay_mixed_interleaving(inputs.mixed_bundle,
        str("mixed_released_context_raw_first_", inputs.raw_first), observed, inputs.raw_first);
    if result != 1 {
        print("mixed session after caller SSL_CTX release failed: raw_first=", inputs.raw_first,
            " RPK peer=", observed.rpk_peer, " X.509 leaf=", observed.x509_leaf_api);
        assert(false);
    }
    print("mixed sessions survived caller SSL_CTX release: raw_first=", inputs.raw_first);
}

fn verify_raw_default_fallbacks(inputs: MixedInputs) {
    for fallback_sni in["", "unknown.example.com"] {
        var fallback = MixedObservation {
        };
        let probe = mixed_probe_input(inputs, fallback_sni, "api.example.com", 13);
        let result = probe_mixed_interleaved(probe, fallback);
        if result != 1 || fallback.rpk_peer == 0 || fallback.rpk_pin_match == 0 ||
        fallback.x509_leaf_api == 0 {
            print("mixed raw default fallback failed: SNI=", fallback_sni, " result=", result,
                " RPK peer=", fallback.rpk_peer, " pin=", fallback.rpk_pin_match,
                " X.509 API=", fallback.x509_leaf_api);
            assert(false);
        }
        let label = if fallback_sni.len == 0 {
            "mixed_raw_default_missing_sni"
        } else {
            "mixed_raw_default_unknown_sni"
        };
        replay_mixed_rpk(inputs.bundle, label, fallback, true, true, false);
        replay_mixed_action(MixedActionInput {
                bundle: inputs.mixed_bundle,
                label: label,
                sni_kind: if fallback_sni.len == 0 {
                    4
                } else {
                    3
                },
                default_set: 10,
                peer_format: 1,
                offered_format: 1,
                handshake: true,
                verified: true,
                pin_matches: true,
                app_data: true,
                observed_result: 0,
            });
        verify_raw_default_wrong_pin(inputs, fallback_sni);
    }
    print("mixed RPK default passed: missing/unknown SNI and wrong-pin rejection");
}

fn verify_raw_default_wrong_pin(inputs: MixedInputs, fallback_sni: const u8[:]) {
    var observed = MixedObservation {
    };
    var probe = mixed_probe_input(inputs, fallback_sni, "api.example.com", 13);
    probe.use_wrong_pin = 1;
    let result = probe_mixed_interleaved(probe, observed);
    assert(result == 2);
    assert(observed.rpk_peer != 0);
    assert(observed.rpk_verify_ok == 0);
    assert(observed.rpk_pin_match == 0);
    replay_mixed_rpk(inputs.bundle, "mixed_raw_default_wrong_pin", observed, true, false, false);
    replay_mixed_action(MixedActionInput {
            bundle: inputs.mixed_bundle,
            label: "mixed_raw_default_wrong_pin",
            sni_kind: if fallback_sni.len == 0 {
                4
            } else {
                3
            },
            default_set: 10,
            peer_format: 1,
            offered_format: 1,
            handshake: observed.rpk_handshake != 0,
            verified: observed.rpk_verify_ok != 0,
            pin_matches: observed.rpk_pin_match != 0,
            app_data: observed.rpk_application_exchange != 0,
            observed_result: 2,
        });
}

fn verify_rpk_offer_on_x509(inputs: MixedInputs) {
    var observed = MixedObservation {
    };
    var probe = mixed_probe_input(inputs, "api.example.com", "api.example.com", 13);
    let result = probe_mixed_interleaved(probe, observed);
    if result != 3 || observed.rpk_peer != 0 || observed.rpk_alert_received == 0 ||
    observed.x509_handshake == 0 || observed.x509_verify_ok == 0 ||
    observed.x509_hostname_ok == 0 {
        print("RPK offer on X.509 host was not isolated: result=", result,
            " peer=", observed.rpk_peer, " alert=", observed.rpk_alert_description,
            " X.509 verify=", observed.x509_verify_ok);
        assert(false);
    }
    replay_mixed_rpk(inputs.bundle, "mixed_rpk_offer_on_x509_host", observed, true, false, true);
    replay_mixed_action(MixedActionInput {
            bundle: inputs.mixed_bundle,
            label: "mixed_rpk_offer_on_x509_host",
            sni_kind: 2,
            default_set: 10,
            peer_format: 0,
            offered_format: 1,
            handshake: false,
            verified: false,
            pin_matches: false,
            app_data: false,
            observed_result: 3,
        });
}

fn verify_x509_default_fallbacks(inputs: MixedInputs) {
    for fallback_sni in["unknown.example.com", ""] {
        var fallback = MixedObservation {
        };
        let probe = mixed_probe_input(inputs, "unknown.example.com", fallback_sni, 13);
        let result = probe_mixed_interleaved(probe, fallback);
        if result != 3 || fallback.rpk_peer != 0 || fallback.x509_handshake == 0 ||
        fallback.x509_verify_ok == 0 || fallback.x509_hostname_ok == 0 ||
        fallback.x509_leaf_api == 0 {
            print("mixed X.509 default fallback failed: SNI=", fallback_sni,
                " result=", result, " RPK peer=", fallback.rpk_peer,
                " type=", fallback.rpk_negotiated_type, " RPK verify=", fallback.rpk_verify_ok,
                " pin=", fallback.rpk_pin_match, " alert=", fallback.rpk_alert_description,
                " X.509 verify=", fallback.x509_verify_ok, " host=", fallback.x509_hostname_ok);
            assert(false);
        }
        replay_mixed_action(MixedActionInput {
                bundle: inputs.mixed_bundle,
                label: "mixed_rpk_offer_on_x509_default",
                sni_kind: if fallback_sni.len == 0 {
                    4
                } else {
                    3
                },
                default_set: 20,
                peer_format: 0,
                offered_format: 1,
                handshake: false,
                verified: false,
                pin_matches: false,
                app_data: false,
                observed_result: 3,
            });
    }
    print("mixed X.509 default passed: unknown/absent SNI and RPK-offer rejection");
}

fn verify_missing_rpk_sni(inputs: MixedInputs) {
    var observed = MixedObservation {
    };
    let probe = mixed_probe_input(inputs, "", "api.example.com", 13);
    let result = probe_mixed_interleaved(probe, observed);
    if result != 6 || observed.rpk_peer != 0 || observed.rpk_alert_received == 0 ||
    observed.rpk_alert_description != 112 || observed.x509_handshake == 0 ||
    observed.x509_verify_ok == 0 {
        print("missing RPK SNI without default was not rejected explicitly: result=", result,
            " alert=", observed.rpk_alert_description, " X.509 verify=", observed.x509_verify_ok);
        assert(false);
    }
    replay_mixed_rpk(inputs.bundle, "mixed_missing_rpk_sni_without_default", observed, true, false, false);
    replay_mixed_action(MixedActionInput {
            bundle: inputs.mixed_bundle,
            label: "mixed_missing_rpk_sni_without_default",
            sni_kind: 4,
            default_set: 0,
            peer_format: 0,
            offered_format: 1,
            handshake: false,
            verified: false,
            pin_matches: false,
            app_data: false,
            observed_result: 4,
        });
    print("mixed no-default missing SNI rejected with unrecognized_name");
}

struct MixedCertificateMap {
    credentials: silly_tls::Certificate[2],
    names: silly_tls::Binding[2],
}

fn mixed_certificate_map(raw_key: const u8[:], api_pem: const u8[:], api_key: const u8[:],
    raw_first: bool) -> MixedCertificateMap {
    let raw = silly_tls::Certificate {
        format: silly_tls::CredentialFormat.RawPublicKey,
        raw_key: raw_key,
    };
    let x509 = silly_tls::Certificate {
        chain: api_pem,
        key: api_key,
    };
    let credentials_raw_first: silly_tls::Certificate[2] = [raw, x509];
    let credentials_x509_first: silly_tls::Certificate[2] = [x509, raw];
    let bindings_raw_first: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "rpk.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 1
        },
    ];
    let bindings_x509_first: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "rpk.example.com",
            certificate: 1
        },
    ];
    let names = if raw_first {
        bindings_raw_first
    } else {
        bindings_x509_first
    };
    let credentials = if raw_first {
        credentials_raw_first
    } else {
        credentials_x509_first
    };
    return MixedCertificateMap {
        credentials: credentials,
        names: names,
    };
}

fn verify_mixed_map_defaults(inputs: MixedInputs, map: MixedCertificateMap) {
    let x509_default_index = if inputs.raw_first {
        1
    } else {
        0
    };
    var x509_context, x509_error = silly_tls::prepare_certificates(
        silly_tls::Certificates {
            credentials: map.credentials,
            bindings: map.names,
            default: x509_default_index
        }, silly_tls::Policy {
        });
    defer silly_tls::free_context(x509_context);
    assert(x509_error.field == silly_tls::PolicyField.None);
    assert(x509_context.handle != 0);
    var x509_inputs = inputs;
    x509_inputs.context = x509_context.handle;
    verify_x509_default_fallbacks(x509_inputs);
    var no_default_context, no_default_error = silly_tls::prepare_certificates(
        silly_tls::Certificates {
            credentials: map.credentials,
            bindings: map.names,
            default: -1
        }, silly_tls::Policy {
        });
    defer silly_tls::free_context(no_default_context);
    assert(no_default_error.field == silly_tls::PolicyField.None);
    assert(no_default_context.handle != 0);
    var no_default_inputs = inputs;
    no_default_inputs.context = no_default_context.handle;
    verify_missing_rpk_sni(no_default_inputs);
}

fn verify_mixed_map_x509_tls12(bundle: i64, mixed_bundle: i64, certs_dir: const u8[:], raw_first: bool) {
    let raw_key_path = str(certs_dir, "/rpk.key");
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let map = mixed_certificate_map(raw_key_path, api_pem, api_key, raw_first);
    var context, error = silly_tls::prepare_certificates(
        silly_tls::Certificates {
            credentials: map.credentials,
            bindings: map.names,
            default: 0
        },
        silly_tls::Policy {
        });
    defer silly_tls::free_context(context);
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    let ca_path = str(certs_dir, "/ca.pem");
    let peer = vh_tls_probe_sni_tls12(context.handle, ca_path, "api.example.com");
    if peer != 10 {
        print("mixed map X.509 neighbor failed TLS 1.2: raw_first=", raw_first, " peer_credential=", peer);
        assert(false);
    }
    print("mixed map X.509 neighbor served TLS 1.2: raw_first=", raw_first);

    let expected_key = str(certs_dir, "/rpk.pub");
    let wrong_key = str(certs_dir, "/wrong.pub");
    let rpk_request = "GET /raw-key HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    let x509_request = "GET /certificate HTTP/1.1\r\nHost: rpk.example.com\r\n\r\n";
    let inputs = MixedInputs {
        bundle: bundle,
        mixed_bundle: mixed_bundle,
        context: context.handle,
        expected_key: expected_key,
        wrong_key: wrong_key,
        ca_path: ca_path,
        raw_first: raw_first,
        rpk_request: rpk_request,
        x509_request: x509_request,
    };
    verify_mixed_interleaving(inputs);
    verify_released_mixed_context(inputs, map.credentials, map.names);
    if raw_first {
        verify_raw_default_fallbacks(inputs);
    }
    verify_rpk_offer_on_x509(inputs);
    verify_mixed_map_defaults(inputs, map);
}
