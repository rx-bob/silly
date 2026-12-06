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
extern fn vh_tls_probe_mixed_interleaved(context: i64, expected_key: const u8[:], wrong_key: const u8[:],
    ca_path: const u8[:], rpk_sni: const u8[:], x509_sni: const u8[:],
    rpk_request: const u8[:], x509_request: const u8[:], version: i64,
    offer_x509: i64, use_wrong_pin: i64, release_published_context: i64,
    observation: MixedObservation&) -> i64;

struct MixedObservation {
    rpk_handshake: i64 = 0,
    rpk_peer: i64 = 0,
    rpk_pin_match: i64 = 0,
    rpk_verify_ok: i64 = 0,
    rpk_negotiated_type: i64 = 0,
    rpk_tls12: i64 = 0,
    rpk_tls13: i64 = 0,
    rpk_alpn_http11: i64 = 0,
    rpk_application_exchange: i64 = 0,
    rpk_alert_received: i64 = 0,
    rpk_alert_description: i64 = 0,
    rpk_failure_side: i64 = 0,
    rpk_server_result: i64 = 0,
    rpk_ssl_error: i64 = 0,
    x509_handshake: i64 = 0,
    x509_verify_ok: i64 = 0,
    x509_hostname_ok: i64 = 0,
    x509_leaf_api: i64 = 0,
    x509_negotiated_type: i64 = 0,
    x509_tls12: i64 = 0,
    x509_tls13: i64 = 0,
    x509_alpn_http11: i64 = 0,
    x509_application_exchange: i64 = 0,
    x509_alert_received: i64 = 0,
    x509_alert_description: i64 = 0,
    x509_failure_side: i64 = 0,
    x509_server_result: i64 = 0,
}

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

struct MixedModelState {
    accepting_listener: i64 = 1,
    raw_set: i64 = 10,
    x509_set: i64 = 20,
    session_a_selected: i64 = 0,
    session_a_set: i64 = 0,
    session_a_peer: i64 = 0,
    session_a_offer: i64 = 0,
    session_a_result: i64 = 5,
    session_a_app_data: bool = false,
    session_b_selected: i64 = 0,
    session_b_set: i64 = 0,
    session_b_peer: i64 = 0,
    session_b_offer: i64 = 0,
    session_b_result: i64 = 5,
    session_b_app_data: bool = false,
}

fn mixed_model_json(state: MixedModelState) -> u8[>..] {
    return str("{\"accepting_listener\":", state.accepting_listener,
        ",\"raw_set\":", state.raw_set, ",\"x509_set\":", state.x509_set,
        ",\"session_a_selected\":", state.session_a_selected,
        ",\"session_a_set\":", state.session_a_set,
        ",\"session_a_peer\":", state.session_a_peer,
        ",\"session_a_offer\":", state.session_a_offer,
        ",\"session_a_result\":", state.session_a_result,
        ",\"session_a_app_data\":", virtual_host_replay::bool_text(state.session_a_app_data),
        ",\"session_b_selected\":", state.session_b_selected,
        ",\"session_b_set\":", state.session_b_set,
        ",\"session_b_peer\":", state.session_b_peer,
        ",\"session_b_offer\":", state.session_b_offer,
        ",\"session_b_result\":", state.session_b_result,
        ",\"session_b_app_data\":", virtual_host_replay::bool_text(state.session_b_app_data), "}");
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

fn replay_mixed_rpk(bundle: i64, label: const u8[:], observed: MixedObservation,
    raw_host_selected: bool, offer_rpk: bool, requested_tls12: bool) {
    var failure_class: i64 = 6;
    if observed.rpk_peer != 0 && observed.rpk_pin_match == 0 && observed.rpk_verify_ok == 0 {
        failure_class = 2;
    } else if !offer_rpk && observed.rpk_peer == 0 && observed.rpk_failure_side == 2 &&
        observed.rpk_server_result < 0 && observed.rpk_alert_received != 0 &&
        (observed.rpk_alert_description == 40 || observed.rpk_alert_description == 43) {
        failure_class = 3;
    } else if raw_host_selected && offer_rpk && observed.rpk_handshake != 0 &&
        observed.rpk_peer != 0 && observed.rpk_pin_match != 0 && observed.rpk_verify_ok != 0 &&
        observed.rpk_negotiated_type == 2 && observed.rpk_alpn_http11 != 0 {
        failure_class = 0;
    }
    let evidence = NativeRpkObservation {
        handshake_complete: observed.rpk_handshake,
        peer_rpk: observed.rpk_peer,
        peer_key_match: observed.rpk_pin_match,
        verify_ok: observed.rpk_verify_ok,
        app_data: observed.rpk_application_exchange,
        negotiated_type: observed.rpk_negotiated_type,
        failure_class: failure_class,
        negotiated_tls13: observed.rpk_tls13,
        negotiated_tls12: observed.rpk_tls12,
        client_ssl_error: observed.rpk_ssl_error,
        server_result: observed.rpk_server_result,
        client_alert_received: observed.rpk_alert_received,
        client_alert_description: observed.rpk_alert_description,
        failure_side: observed.rpk_failure_side,
        requested_tls12: if requested_tls12 { 1 } else { 0 },
    };
    replay_handshake(bundle, label, true, offer_rpk, evidence);
}

fn replay_mixed_action(bundle: i64, label: const u8[:], sni_kind: i64,
    default_set: i64, peer_format: i64, offered_format: i64,
    handshake: bool, verified: bool, pin_matches: bool, app_data: bool,
    observed_result: i64) {
    let replay = saul::replay_start(bundle, "TlsMixedRpk");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var state = MixedModelState {};
    virtual_host_replay::begin_init(replay, str(label, "_init"), "[]", mixed_model_json(state));
    let selected_set = if sni_kind == 1 { 10 } else if sni_kind == 2 { 20 } else { default_set };
    let selected = if selected_set == 10 { 1 } else if selected_set == 20 { 2 } else { 0 };
    let args = str("1,", sni_kind, ",", default_set, ",", peer_format, ",", offered_format, ",",
        virtual_host_replay::bool_text(handshake), ",",
        virtual_host_replay::bool_text(verified), ",",
        virtual_host_replay::bool_text(pin_matches), ",",
        virtual_host_replay::bool_text(app_data), ",", observed_result);
    virtual_host_replay::begin_action(replay, str(label, "_observe"), "observe_a", args);
    state.session_a_selected = selected;
    state.session_a_set = selected_set;
    state.session_a_peer = peer_format;
    state.session_a_offer = offered_format;
    state.session_a_result = observed_result;
    state.session_a_app_data = app_data;
    virtual_host_replay::finish_action(replay, str(label, "_observe"), mixed_model_json(state));
}

fn replay_mixed_interleaving(bundle: i64, label: const u8[:],
    observed: MixedObservation, raw_first: bool) {
    let replay = saul::replay_start(bundle, "TlsMixedRpk");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var state = MixedModelState {};
    let init_label = str(label, "_init");
    virtual_host_replay::begin_init(replay, init_label, "[]", mixed_model_json(state));

    let default_set = if raw_first { 10 } else { 20 };
    let raw_peer = if observed.rpk_peer != 0 { 1 } else { 0 };
    let raw_handshake = observed.rpk_handshake != 0;
    let raw_verified = observed.rpk_verify_ok != 0;
    let raw_pin = observed.rpk_pin_match != 0;
    let raw_data = observed.rpk_application_exchange != 0;
    let raw_label = str(label, "_observe_rpk");
    let raw_args = str("1,1,", default_set, ",", raw_peer, ",1,",
        virtual_host_replay::bool_text(raw_handshake), ",",
        virtual_host_replay::bool_text(raw_verified), ",",
        virtual_host_replay::bool_text(raw_pin), ",",
        virtual_host_replay::bool_text(raw_data), ",0");
    virtual_host_replay::begin_action(replay, raw_label, "observe_a", raw_args);
    state.session_a_selected = 1;
    state.session_a_set = 10;
    state.session_a_peer = raw_peer;
    state.session_a_offer = 1;
    state.session_a_result = 0;
    state.session_a_app_data = raw_data;
    virtual_host_replay::finish_action(replay, raw_label, mixed_model_json(state));

    let x509_peer = if observed.x509_handshake != 0 && observed.x509_leaf_api != 0 { 2 } else { 0 };
    let x509_handshake = observed.x509_handshake != 0;
    let x509_verified = observed.x509_verify_ok != 0 && observed.x509_hostname_ok != 0;
    let x509_data = observed.x509_application_exchange != 0;
    let x509_label = str(label, "_observe_x509");
    let x509_args = str("1,2,", default_set, ",", x509_peer, ",2,",
        virtual_host_replay::bool_text(x509_handshake), ",",
        virtual_host_replay::bool_text(x509_verified), ",false,",
        virtual_host_replay::bool_text(x509_data), ",1");
    virtual_host_replay::begin_action(replay, x509_label, "observe_b", x509_args);
    state.session_b_selected = 2;
    state.session_b_set = 20;
    state.session_b_peer = x509_peer;
    state.session_b_offer = 2;
    state.session_b_result = 1;
    state.session_b_app_data = x509_data;
    virtual_host_replay::finish_action(replay, x509_label, mixed_model_json(state));
}

fn verify_mixed_map_x509_tls12(bundle: i64, mixed_bundle: i64, certs_dir: const u8[:], raw_first: bool) {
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
        // Keep the first map context as the accepting carrier so the reversed
        // order exercises switching to the RPK member during ClientHello.
        default: 0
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

    let expected_key = str(certs_dir, "/rpk.pub");
    let wrong_key = str(certs_dir, "/wrong.pub");
    let rpk_request = "GET /raw-key HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    let x509_request = "GET /certificate HTTP/1.1\r\nHost: rpk.example.com\r\n\r\n";
    for version in [12, 13] {
        var observed = MixedObservation {};
        let result = vh_tls_probe_mixed_interleaved(context.handle, expected_key, wrong_key,
            ca_path, "rpk.example.com", "api.example.com", rpk_request, x509_request,
            version, 0, 0, 0, observed);
        replay_mixed_interleaving(mixed_bundle,
            str("mixed_interleaved_raw_first_", raw_first, "_tls_", version), observed, raw_first);
        if result != 1 {
            print("interleaved mixed map failed: raw_first=", raw_first, " TLS=", version,
                " RPK peer=", observed.rpk_peer, " pin=", observed.rpk_pin_match,
                " verify=", observed.rpk_verify_ok, " alert=", observed.rpk_alert_description,
                " side=", observed.rpk_failure_side, " server_result=", observed.rpk_server_result,
                " client_error=", observed.rpk_ssl_error,
                " X.509 verify=", observed.x509_verify_ok,
                " hostname=", observed.x509_hostname_ok);
            assert(false);
        }
        print("interleaved mixed RPK/X.509 passed: raw_first=", raw_first, " TLS=", version,
            " ALPN=http/1.1 RPK Host=api.example.com X.509 Host=rpk.example.com");
    }

    // Drop the caller's published SSL_CTX reference after SSL_new but before
    // ClientHello processing. The sealed map must survive through both callbacks.
    var released_context, released_error = silly_tls::prepare_certificates(
        silly_tls::Certificates { credentials: credentials, bindings: names, default: 0 },
        silly_tls::Policy {});
    assert(released_error.field == silly_tls::PolicyField.None && released_context.handle != 0);
    var released_observation = MixedObservation {};
    let released_result = vh_tls_probe_mixed_interleaved(released_context.handle,
        expected_key, wrong_key, ca_path, "rpk.example.com", "api.example.com",
        rpk_request, x509_request, 13, 0, 0, 1, released_observation);
    released_context.handle = 0;
    replay_mixed_interleaving(mixed_bundle,
        str("mixed_released_context_raw_first_", raw_first), released_observation, raw_first);
    if released_result != 1 {
        print("mixed session after caller SSL_CTX release failed: raw_first=", raw_first,
            " RPK peer=", released_observation.rpk_peer,
            " X.509 leaf=", released_observation.x509_leaf_api);
        assert(false);
    }
    print("mixed sessions survived caller SSL_CTX release: raw_first=", raw_first);

    // Absent and unknown SNI must select the explicit raw-key default, and the
    // wrong pin must still fail when that default is selected.
    if raw_first {
        for fallback_sni in ["", "unknown.example.com"] {
            var fallback = MixedObservation {};
            let fallback_result = vh_tls_probe_mixed_interleaved(context.handle, expected_key,
                wrong_key, ca_path, fallback_sni, "api.example.com", rpk_request,
                x509_request, 13, 0, 0, 0, fallback);
            if fallback_result != 1 || fallback.rpk_peer == 0 || fallback.rpk_pin_match == 0 ||
                fallback.x509_leaf_api == 0 {
                print("mixed raw default fallback failed: raw_first=", raw_first,
                    " SNI=", fallback_sni, " result=", fallback_result,
                    " RPK peer=", fallback.rpk_peer, " pin=", fallback.rpk_pin_match,
                    " X.509 API=", fallback.x509_leaf_api);
                assert(false);
            }
            let fallback_label = if fallback_sni.len == 0 { "mixed_raw_default_missing_sni" }
                else { "mixed_raw_default_unknown_sni" };
            replay_mixed_rpk(bundle, fallback_label, fallback, true, true, false);
            replay_mixed_action(mixed_bundle, fallback_label,
                if fallback_sni.len == 0 { 4 } else { 3 }, 10, 1, 1,
                true, true, true, true, 0);

            var bad_pin = MixedObservation {};
            let bad_pin_result = vh_tls_probe_mixed_interleaved(context.handle, expected_key,
                wrong_key, ca_path, fallback_sni, "api.example.com", rpk_request,
                x509_request, 13, 0, 1, 0, bad_pin);
            assert(bad_pin_result == 2 && bad_pin.rpk_peer != 0 &&
                bad_pin.rpk_verify_ok == 0 && bad_pin.rpk_pin_match == 0);
            replay_mixed_rpk(bundle, "mixed_raw_default_wrong_pin", bad_pin, true, false, false);
            replay_mixed_action(mixed_bundle, "mixed_raw_default_wrong_pin",
                if fallback_sni.len == 0 { 4 } else { 3 }, 10, 1, 1,
                bad_pin.rpk_handshake != 0, bad_pin.rpk_verify_ok != 0,
                bad_pin.rpk_pin_match != 0, bad_pin.rpk_application_exchange != 0, 2);
        }
        print("mixed RPK default passed: missing/unknown SNI and wrong-pin rejection");
    }

    // A client offering only RPK to the named X.509 host must be rejected
    // without disturbing a concurrent, normally verified X.509 session.
    var wrong_format = MixedObservation {};
    let wrong_format_result = vh_tls_probe_mixed_interleaved(context.handle,
        expected_key, wrong_key, ca_path, "api.example.com", "api.example.com",
        rpk_request, x509_request, 13, 0, 0, 0, wrong_format);
    if wrong_format_result != 3 || wrong_format.rpk_peer != 0 ||
        wrong_format.rpk_alert_received == 0 || wrong_format.x509_handshake == 0 ||
        wrong_format.x509_verify_ok == 0 || wrong_format.x509_hostname_ok == 0 {
        print("RPK offer on X.509 host was not isolated: result=", wrong_format_result,
            " peer=", wrong_format.rpk_peer, " alert=", wrong_format.rpk_alert_description,
            " X.509 verify=", wrong_format.x509_verify_ok);
        assert(false);
    }
    replay_mixed_rpk(bundle, "mixed_rpk_offer_on_x509_host", wrong_format,
        true, false, true);
    replay_mixed_action(mixed_bundle, "mixed_rpk_offer_on_x509_host", 2, 10,
        0, 1, false, false, false, false, 3);

    // Rebuild with the X.509 member as explicit default. No SNI and an unknown
    // SNI both verify the API chain while the RPK-only client is rejected.
    let x509_default_index = if raw_first { 1 } else { 0 };
    var x509_default_context, x509_default_error = silly_tls::prepare_certificates(
        silly_tls::Certificates { credentials: credentials, bindings: names,
            default: x509_default_index }, silly_tls::Policy {});
    defer silly_tls::free_context(x509_default_context);
    assert(x509_default_error.field == silly_tls::PolicyField.None &&
        x509_default_context.handle != 0);
    for fallback_sni in ["unknown.example.com", ""] {
        var fallback = MixedObservation {};
        let fallback_result = vh_tls_probe_mixed_interleaved(x509_default_context.handle,
            expected_key, wrong_key, ca_path, "unknown.example.com", fallback_sni,
            rpk_request, x509_request, 13, 0, 0, 0, fallback);
        if fallback_result != 3 || fallback.rpk_peer != 0 ||
            fallback.x509_handshake == 0 || fallback.x509_verify_ok == 0 ||
            fallback.x509_hostname_ok == 0 || fallback.x509_leaf_api == 0 {
            print("mixed X.509 default fallback failed: raw_first=", raw_first,
                " SNI=", fallback_sni, " result=", fallback_result,
                " RPK peer=", fallback.rpk_peer, " type=", fallback.rpk_negotiated_type,
                " RPK verify=", fallback.rpk_verify_ok, " pin=", fallback.rpk_pin_match,
                " alert=", fallback.rpk_alert_description,
                " X.509 verify=", fallback.x509_verify_ok,
                " host=", fallback.x509_hostname_ok);
            assert(false);
        }
        replay_mixed_action(mixed_bundle, "mixed_rpk_offer_on_x509_default",
            if fallback_sni.len == 0 { 4 } else { 3 }, 20, 0, 1,
            false, false, false, false, 3);
    }
    print("mixed X.509 default passed: unknown/absent SNI and RPK-offer rejection");

    let no_default_context, no_default_error = silly_tls::prepare_certificates(
        silly_tls::Certificates { credentials: credentials, bindings: names,
            default: -1 }, silly_tls::Policy {});
    defer silly_tls::free_context(no_default_context);
    assert(no_default_error.field == silly_tls::PolicyField.None &&
        no_default_context.handle != 0);
    var no_default = MixedObservation {};
    let no_default_result = vh_tls_probe_mixed_interleaved(no_default_context.handle,
        expected_key, wrong_key, ca_path, "", "api.example.com", rpk_request,
        x509_request, 13, 0, 0, 0, no_default);
    if no_default_result != 6 || no_default.rpk_peer != 0 ||
        no_default.rpk_alert_received == 0 || no_default.rpk_alert_description != 112 ||
        no_default.x509_handshake == 0 || no_default.x509_verify_ok == 0 {
        print("missing RPK SNI without default was not rejected explicitly: result=",
            no_default_result, " alert=", no_default.rpk_alert_description,
            " X.509 verify=", no_default.x509_verify_ok);
        assert(false);
    }
    replay_mixed_rpk(bundle, "mixed_missing_rpk_sni_without_default", no_default,
        true, false, false);
    replay_mixed_action(mixed_bundle, "mixed_missing_rpk_sni_without_default",
        4, 0, 0, 1, false, false, false, false, 4);
    print("mixed no-default missing SNI rejected with unrecognized_name");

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
    verify_mixed_map_x509_tls12(bundle, mixed_bundle, certs_dir, true);
    verify_mixed_map_x509_tls12(bundle, mixed_bundle, certs_dir, false);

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
