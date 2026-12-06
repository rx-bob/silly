namespace virtual_host_rpk;

import rpk_state from "../rpk_state";
import rpk_verify_mixed from "../rpk_verify_mixed";
import saul from "../../../../../../../saul.goose";
import virtual_host_replay from "../../virtual-host/replay";

import tls.tls;

struct RpkInputs {
    bundle: i64,
    mixed_bundle: i64,
    certs_dir: const u8[:],
    context: i64,
    expected_key: const u8[:],
    request: const u8[:],
}

fn verify_rpk_success(inputs: RpkInputs) {
    var observed13 = NativeRpkObservation {
    };
    assert(vh_tls_probe_rpk(inputs.context, inputs.expected_key, "0", inputs.request, 13,
        observed13) == 1);
    replay_handshake(inputs.bundle, "rpk_tls13_pinned_success", true, true, observed13);
    var observed12 = NativeRpkObservation {
    };
    assert(vh_tls_probe_rpk(inputs.context, inputs.expected_key, "0", inputs.request, 12,
        observed12) == 1);
    replay_handshake(inputs.bundle, "rpk_tls12_pinned_success", true, true, observed12);
    print("rpk pinned application-data exchange passed for TLS 1.2 and TLS 1.3");
    verify_mixed_map_x509_tls12(inputs.bundle, inputs.mixed_bundle, inputs.certs_dir, true);
    verify_mixed_map_x509_tls12(inputs.bundle, inputs.mixed_bundle, inputs.certs_dir, false);
}

fn verify_rpk_rejections(bundle: i64, context: i64, expected_key: const u8[:],
    wrong_key: const u8[:], request: const u8[:]) {
    var wrong_pin_observation = NativeRpkObservation {
    };
    let wrong_pin = vh_tls_probe_rpk(context, wrong_key, "0", request, 13, wrong_pin_observation);
    assert(wrong_pin == 2);
    assert(wrong_pin_observation.peer_rpk != 0);
    assert(wrong_pin_observation.verify_ok == 0);
    assert(wrong_pin_observation.peer_key_match == 0);
    print("rpk wrong-pin rejection observed: peer_rpk=", wrong_pin_observation.peer_rpk,
        " verify_ok=", wrong_pin_observation.verify_ok,
        " key_match=", wrong_pin_observation.peer_key_match);
    replay_handshake(bundle, "rpk_wrong_pin_rejected", true, true, wrong_pin_observation);

    var wrong_type_observation = NativeRpkObservation {
    };
    let wrong_type = vh_tls_probe_rpk(context, expected_key, "1", request, 13, wrong_type_observation);
    assert(wrong_type == 3);
    assert(wrong_type_observation.failure_side == 2);
    assert(wrong_type_observation.server_result < 0);
    assert(wrong_type_observation.client_alert_received != 0);
    assert(wrong_type_observation.client_alert_description == 40 ||
        wrong_type_observation.client_alert_description == 43);
    print("rpk incompatible-offer rejection observed: server_result=",
        wrong_type_observation.server_result,
        " client_alert=", wrong_type_observation.client_alert_description,
        " failure_side=", wrong_type_observation.failure_side);
    replay_handshake(bundle, "rpk_x509_offer_rejected", true, false, wrong_type_observation);
    verify_rpk_unrelated_failure(bundle, context, expected_key, request);
}

fn verify_rpk_unrelated_failure(bundle: i64, context: i64,
    expected_key: const u8[:], request: const u8[:]) {
    var observation = NativeRpkObservation {
    };
    let result = vh_tls_probe_rpk(context, expected_key, "2", request, 13, observation);
    if result != 6 {
        print("unrelated TLS failure misclassified: result=", result,
            " side=", observation.failure_side,
            " client_error=", observation.client_ssl_error,
            " server_result=", observation.server_result,
            " alert_received=", observation.client_alert_received,
            " alert=", observation.client_alert_description,
            " client_provider_error=", observation.client_provider_error,
            " server_provider_error=", observation.server_provider_error);
        assert(false);
    }
    print("rpk unrelated TLS failure classified separately: failure_class=",
        observation.failure_class, " failure_side=", observation.failure_side);
    replay_handshake(bundle, "rpk_unrelated_failure_not_offer_mismatch", true, true, observation);
    print("rpk pinned handshake and negative cases passed");
}

fn verify_rpk(bundle: i64, mixed_bundle: i64, certs_dir: const u8[:]) {
    vh_print_linked_openssl_version();
    let capability = silly_tls_rpk_supported() != 0;
    let raw_key = str(certs_dir, "/rpk.key");
    let expected_key = str(certs_dir, "/rpk.pub");
    let wrong_key = str(certs_dir, "/wrong.pub");
    let bindings: silly_tls::Binding[1] = [silly_tls::Binding {
            name: "rpk.example.com",
            certificate: 0
        }];
    let credentials: silly_tls::Certificate[1] = [silly_tls::Certificate {
            format: silly_tls::CredentialFormat.RawPublicKey,
            raw_key: raw_key
        }];
    var context, error = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials,
            bindings: bindings,
            default: 0
        }, silly_tls::Policy {
        });
    defer silly_tls::free_context(context);

    if !capability {
        assert(context.handle == 0);
        assert(error.field == silly_tls::PolicyField.Unsupported);
        replay_handshake(bundle, "rpk_unsupported_startup", false, true, NativeRpkObservation {
                failure_class: 10
            });
        print("rpk unsupported provider rejected explicit configuration");
        return;
    }
    if error.field != silly_tls::PolicyField.None || context.handle == 0 {
        print("RPK preparation failed with field ", error.field, " index ", error.index);
        assert(false);
    }
    let request = "GET / HTTP/1.1\r\nHost: rpk.example.com\r\n\r\n";
    verify_rpk_success(RpkInputs {
            bundle: bundle,
            mixed_bundle: mixed_bundle,
            certs_dir: certs_dir,
            context: context.handle,
            expected_key: expected_key,
            request: request,
        });
    verify_rpk_rejections(bundle, context.handle, expected_key, wrong_key, request);
}
