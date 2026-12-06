// RFC 7250 RPK startup and wire replay.
namespace virtual_host_rpk;

import saul from "../../../saul.goose";
import tls from "../../tls";

import.virtual_host_replay;

extern fn silly_tls_rpk_supported() -> i64;
extern fn vh_print_linked_openssl_version();
extern fn vh_tls_probe_rpk(context_handle: i64, expected_key_path: const u8[:],
    offer: const u8[:], request: const u8[:], version: i64,
    observation: NativeRpkObservation&) -> i64;
extern fn vh_tls_probe_sni_tls12(context_handle: i64, ca_path: const u8[:], sni_name: const u8[:]) -> i64;

struct NativeRpkObservation {
    handshake_complete: i64 = 0,
    peer_rpk: i64 = 0,
    peer_key_match: i64 = 0,
    verify_ok: i64 = 0,
    app_data: i64 = 0,
    negotiated_type: i64 = 0,
    failure_class: i64 = 0,
    negotiated_tls13: i64 = 0,
    negotiated_tls12: i64 = 0,
    client_ssl_error: i64 = 0,
    server_result: i64 = 0,
    client_provider_error: i64 = 0,
    server_provider_error: i64 = 0,
    client_alert_received: i64 = 0,
    client_alert_level: i64 = 0,
    client_alert_description: i64 = 0,
    failure_side: i64 = 0,
    requested_tls12: i64 = 0,
}

struct RpkState {
    provider_capable: bool,
    configured: bool = false,
    requested_rpk: bool = false,
    preparation_succeeded: bool = false,
    published: bool = false,
    preparation_failed: bool = false,
    handshake_complete: bool = false,
    offer_rpk: bool = false,
    peer_rpk: bool = false,
    pin_matches: bool = false,
    verify_ok: bool = false,
    tls13: bool = false,
    tls12: bool = false,
    authenticated: bool = false,
    app_data: bool = false,
    failure_class: i64 = 0,
}

fn rpk_state_json(state: RpkState) -> u8[>..] {
    return str("{\"provider_capable\":", virtual_host_replay::bool_text(state.provider_capable),
        ",\"configured\":", virtual_host_replay::bool_text(state.configured),
        ",\"requested_rpk\":", virtual_host_replay::bool_text(state.requested_rpk),
        ",\"preparation_succeeded\":", virtual_host_replay::bool_text(state.preparation_succeeded),
        ",\"published\":", virtual_host_replay::bool_text(state.published),
        ",\"preparation_failed\":", virtual_host_replay::bool_text(state.preparation_failed),
        ",\"handshake_complete\":", virtual_host_replay::bool_text(state.handshake_complete),
        ",\"offer_rpk\":", virtual_host_replay::bool_text(state.offer_rpk),
        ",\"peer_rpk\":", virtual_host_replay::bool_text(state.peer_rpk),
        ",\"pin_matches\":", virtual_host_replay::bool_text(state.pin_matches),
        ",\"verify_ok\":", virtual_host_replay::bool_text(state.verify_ok),
        ",\"tls13\":", virtual_host_replay::bool_text(state.tls13),
        ",\"tls12\":", virtual_host_replay::bool_text(state.tls12),
        ",\"authenticated\":", virtual_host_replay::bool_text(state.authenticated),
        ",\"app_data\":", virtual_host_replay::bool_text(state.app_data),
        ",\"failure_class\":", state.failure_class, "}");
}

fn replay_handshake(bundle: i64, label: const u8[:], capability: bool, offer_rpk: bool,
    observation: NativeRpkObservation) {
    let replay = saul::replay_start(bundle, "TlsRawPublicKey");
    assert(replay != 0);
    defer saul::replay_free(replay);

    var state = RpkState { provider_capable: capability };
    let init_label = str(label, "_init");
    virtual_host_replay::begin_init(replay, init_label,
        str("[", virtual_host_replay::bool_text(capability), "]"), rpk_state_json(state));

    let configure_label = str(label, "_configure");
    virtual_host_replay::begin_action(replay, configure_label, "configure", "true");
    state.configured = true;
    state.requested_rpk = true;
    virtual_host_replay::finish_action(replay, configure_label, rpk_state_json(state));

    if capability {
        let prepare_label = str(label, "_prepare");
        virtual_host_replay::begin_action(replay, prepare_label, "prepare", "");
        state.preparation_succeeded = true;
        state.published = true;
        virtual_host_replay::finish_action(replay, prepare_label, rpk_state_json(state));

        let evidence_label = str(label, "_handshake_evidence");
        let evidence_args = str(virtual_host_replay::bool_text(offer_rpk), ",",
            virtual_host_replay::bool_text(observation.peer_rpk != 0), ",",
            virtual_host_replay::bool_text(observation.peer_key_match != 0), ",",
            virtual_host_replay::bool_text(observation.verify_ok != 0), ",",
            virtual_host_replay::bool_text(observation.negotiated_tls13 != 0), ",",
            virtual_host_replay::bool_text(observation.negotiated_tls12 != 0), ",",
            virtual_host_replay::bool_text(observation.handshake_complete != 0), ",",
            virtual_host_replay::bool_text(observation.negotiated_type == 2), ",",
            virtual_host_replay::bool_text(observation.requested_tls12 != 0), ",",
            observation.failure_class, ",", observation.failure_side, ",",
            observation.client_ssl_error, ",", observation.server_result, ",",
            virtual_host_replay::bool_text(observation.client_alert_received != 0), ",",
            observation.client_alert_level, ",", observation.client_alert_description, ",",
            observation.client_provider_error, ",", observation.server_provider_error);
        virtual_host_replay::begin_action(replay, evidence_label, "handshake_evidence", evidence_args);
        state.handshake_complete = observation.handshake_complete != 0;
        state.offer_rpk = offer_rpk;
        state.peer_rpk = observation.peer_rpk != 0;
        state.pin_matches = observation.peer_key_match != 0;
        state.verify_ok = observation.verify_ok != 0;
        state.tls13 = observation.negotiated_tls13 != 0;
        state.tls12 = observation.negotiated_tls12 != 0;
        state.failure_class = observation.failure_class;
        state.authenticated = state.provider_capable && state.configured && state.requested_rpk &&
            state.preparation_succeeded && state.published && state.offer_rpk && state.peer_rpk &&
            state.pin_matches && state.verify_ok && (state.tls12 || state.tls13) &&
            state.handshake_complete && state.failure_class == 0;
        virtual_host_replay::finish_action(replay, evidence_label, rpk_state_json(state));

        let expected_data = state.authenticated;
        let data_label = str(label, if expected_data { "_accept_data" } else { "_reject_data" });
        if expected_data {
            virtual_host_replay::begin_action(replay, data_label, "evaluate_application_data", "");
            state.app_data = true;
        } else {
            virtual_host_replay::begin_action(replay, data_label, "reject_application_data", "");
            state.app_data = false;
            state.authenticated = false;
        }
        if expected_data != (observation.app_data != 0) {
            print("production mismatch ", label, " expected app-data=", expected_data,
                " observed app-data=", observation.app_data != 0);
            assert(false);
        }
        virtual_host_replay::finish_action(replay, data_label, rpk_state_json(state));
    } else {
        let reject_label = str(label, "_reject_preparation");
        virtual_host_replay::begin_action(replay, reject_label, "reject_preparation", "");
        state.preparation_failed = true;
        virtual_host_replay::finish_action(replay, reject_label, rpk_state_json(state));
    }
}

fn verify_mixed_map_x509_tls12(certs_dir: const u8[:], raw_first: bool) {
    let raw_key = str(certs_dir, "/rpk.key");
    let api_chain = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let raw = silly_tls::Certificate {
        format: silly_tls::CredentialFormat.RawPublicKey,
        raw_key: raw_key
    };
    let x509 = silly_tls::Certificate {
        chain: api_chain,
        key: api_key
    };
    let credentials_raw_first: silly_tls::Certificate[2] = [raw, x509];
    let credentials_x509_first: silly_tls::Certificate[2] = [x509, raw];
    let bindings_raw_first: silly_tls::Binding[2] = [
        silly_tls::Binding { name: "rpk.example.com", certificate: 0 },
        silly_tls::Binding { name: "api.example.com", certificate: 1 }
    ];
    let bindings_x509_first: silly_tls::Binding[2] = [
        silly_tls::Binding { name: "api.example.com", certificate: 0 },
        silly_tls::Binding { name: "rpk.example.com", certificate: 1 }
    ];
    let names = if raw_first { bindings_raw_first } else { bindings_x509_first };
    let credentials = if raw_first { credentials_raw_first } else { credentials_x509_first };
    var context, error = silly_tls::prepare_certificates(silly_tls::Certificates {
        credentials: credentials,
        bindings: names,
        default: if raw_first { 0 } else { 1 }
    }, silly_tls::Policy {});
    defer silly_tls::free_context(context);
    if error.field != silly_tls::PolicyField.None || context.handle == 0 {
        print("mixed RPK/X.509 map preparation failed: field=", error.field, " index=", error.index);
        assert(false);
    }
    let ca_path = str(certs_dir, "/ca.pem");
    let peer_credential = vh_tls_probe_sni_tls12(context.handle, ca_path, "api.example.com");
    if peer_credential != 10 {
        print("mixed map X.509 neighbor failed TLS 1.2: raw_first=", raw_first,
            " peer_credential=", peer_credential);
        assert(false);
    }
    print("mixed map X.509 neighbor served TLS 1.2: raw_first=", raw_first);
}

fn verify_rpk(bundle: i64, certs_dir: const u8[:]) {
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
    var accepted13_observation = NativeRpkObservation {
    };
    let accepted13 = vh_tls_probe_rpk(context.handle, expected_key, "0", request, 13, accepted13_observation);
    assert(accepted13 == 1);
    replay_handshake(bundle, "rpk_tls13_pinned_success", true, true, accepted13_observation);
    var accepted12_observation = NativeRpkObservation {
    };
    let accepted12 = vh_tls_probe_rpk(context.handle, expected_key, "0", request, 12, accepted12_observation);
    assert(accepted12 == 1);
    replay_handshake(bundle, "rpk_tls12_pinned_success", true, true, accepted12_observation);
    print("rpk pinned application-data exchange passed for TLS 1.2 and TLS 1.3");
    verify_mixed_map_x509_tls12(certs_dir, true);
    verify_mixed_map_x509_tls12(certs_dir, false);

    var wrong_pin_observation = NativeRpkObservation {
    };
    let wrong_pin = vh_tls_probe_rpk(context.handle, wrong_key, "0", request, 13, wrong_pin_observation);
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
    let wrong_type = vh_tls_probe_rpk(context.handle, expected_key, "1", request, 13, wrong_type_observation);
    assert(wrong_type == 3);
    assert(wrong_type_observation.failure_side == 2);
    assert(wrong_type_observation.server_result < 0);
    assert(wrong_type_observation.client_alert_received != 0);
    assert(wrong_type_observation.client_alert_description == 40 ||
        wrong_type_observation.client_alert_description == 43);
    print("rpk incompatible-offer rejection observed: server_result=", wrong_type_observation.server_result,
        " client_alert=", wrong_type_observation.client_alert_description,
        " failure_side=", wrong_type_observation.failure_side);
    replay_handshake(bundle, "rpk_x509_offer_rejected", true, false, wrong_type_observation);

    var unrelated_failure_observation = NativeRpkObservation {
    };
    let unrelated_failure = vh_tls_probe_rpk(context.handle, expected_key, "2", request, 13, unrelated_failure_observation);
    if unrelated_failure != 6 {
        print("unrelated TLS failure misclassified: result=", unrelated_failure,
            " side=", unrelated_failure_observation.failure_side,
            " client_error=", unrelated_failure_observation.client_ssl_error,
            " server_result=", unrelated_failure_observation.server_result,
            " alert_received=", unrelated_failure_observation.client_alert_received,
            " alert=", unrelated_failure_observation.client_alert_description,
            " client_provider_error=", unrelated_failure_observation.client_provider_error,
            " server_provider_error=", unrelated_failure_observation.server_provider_error);
        assert(false);
    }
    print("rpk unrelated TLS failure classified separately: failure_class=",
        unrelated_failure_observation.failure_class,
        " failure_side=", unrelated_failure_observation.failure_side);
    replay_handshake(bundle, "rpk_unrelated_failure_not_offer_mismatch", true, true, unrelated_failure_observation);
    print("rpk pinned handshake and negative cases passed");
}
