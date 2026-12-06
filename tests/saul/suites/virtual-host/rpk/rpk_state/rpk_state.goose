namespace virtual_host_rpk;

import saul from "../../../../../../../saul.goose";
import virtual_host_replay from "../../virtual-host/replay";

import tls.tls;

extern fn silly_tls_rpk_supported() -> i64;

extern fn vh_print_linked_openssl_version();

extern fn vh_tls_probe_rpk(context_handle: i64, expected_key_path: const u8[:],
    offer: const u8[:], request: const u8[:], version: i64,
    observation: NativeRpkObservation&) -> i64;

extern fn vh_tls_probe_sni_tls12(context_handle: i64, ca_path: const u8[:], sni_name: const u8[:]) -> i64;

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

struct MixedProbeInput {
    context: i64,
    expected_key: const u8[:],
    wrong_key: const u8[:],
    ca_path: const u8[:],
    rpk_sni: const u8[:],
    x509_sni: const u8[:],
    rpk_request: const u8[:],
    x509_request: const u8[:],
    version: i64,
    offer_x509: i64,
    use_wrong_pin: i64,
    release_published_context: i64,
}

struct MixedActionInput {
    bundle: i64,
    label: const u8[:],
    sni_kind: i64,
    default_set: i64,
    peer_format: i64,
    offered_format: i64,
    handshake: bool,
    verified: bool,
    pin_matches: bool,
    app_data: bool,
    observed_result: i64,
}

struct MixedProbeFlags {
    context: i64,
    version: i64,
    offer_x509: i64,
    use_wrong_pin: i64,
    release_published_context: i64,
}

extern fn vh_mixed_probe_create(flags: MixedProbeFlags&) -> i64;

extern fn vh_mixed_probe_set_text(probe: i64, field: i64, value: const u8[:]) -> i64;

extern fn vh_mixed_probe_free(probe: i64);

extern fn vh_tls_probe_mixed_interleaved(probe: i64, observation: MixedObservation&) -> i64;

fn probe_mixed_interleaved(input: MixedProbeInput, observation: MixedObservation&) -> i64 {
    let flags = MixedProbeFlags {
        context: input.context,
        version: input.version,
        offer_x509: input.offer_x509,
        use_wrong_pin: input.use_wrong_pin,
        release_published_context: input.release_published_context,
    };
    let probe = vh_mixed_probe_create(flags);
    assert(probe != 0);
    defer vh_mixed_probe_free(probe);
    assert(vh_mixed_probe_set_text(probe, 0, input.expected_key) == 1);
    assert(vh_mixed_probe_set_text(probe, 1, input.wrong_key) == 1);
    assert(vh_mixed_probe_set_text(probe, 2, input.ca_path) == 1);
    assert(vh_mixed_probe_set_text(probe, 3, input.rpk_sni) == 1);
    assert(vh_mixed_probe_set_text(probe, 4, input.x509_sni) == 1);
    assert(vh_mixed_probe_set_text(probe, 5, input.rpk_request) == 1);
    assert(vh_mixed_probe_set_text(probe, 6, input.x509_request) == 1);
    return vh_tls_probe_mixed_interleaved(probe, observation);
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

fn replay_handshake_success(replay: i64, label: const u8[:], offer_rpk: bool,
    observation: NativeRpkObservation, state: RpkState&) {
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
    let data_label = str(label, if expected_data {
            "_accept_data"
        } else {
            "_reject_data"
        });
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
}

fn replay_handshake(bundle: i64, label: const u8[:], capability: bool, offer_rpk: bool,
    observation: NativeRpkObservation) {
    let replay = saul::replay_start(bundle, "TlsRawPublicKey");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var state = RpkState {
        provider_capable: capability
    };
    virtual_host_replay::begin_init(replay, str(label, "_init"),
        str("[", virtual_host_replay::bool_text(capability), "]"), rpk_state_json(state));
    let configure_label = str(label, "_configure");
    virtual_host_replay::begin_action(replay, configure_label, "configure", "true");
    state.configured = true;
    state.requested_rpk = true;
    virtual_host_replay::finish_action(replay, configure_label, rpk_state_json(state));
    if capability {
        replay_handshake_success(replay, label, offer_rpk, observation, state);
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
        requested_tls12: if requested_tls12 {
            1
        } else {
            0
        },
    };
    replay_handshake(bundle, label, true, offer_rpk, evidence);
}

fn replay_mixed_action(input: MixedActionInput) {
    let replay = saul::replay_start(input.bundle, "TlsMixedRpk");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var state = MixedModelState {
    };
    virtual_host_replay::begin_init(replay, str(input.label, "_init"), "[]", mixed_model_json(state));
    let selected_set = if input.sni_kind == 1 {
        10
    } else if input.sni_kind == 2 {
        20
    } else {
        input.default_set
    };
    let selected = if selected_set == 10 {
        1
    } else if selected_set == 20 {
        2
    } else {
        0
    };
    let args = str("1,", input.sni_kind, ",", input.default_set, ",", input.peer_format, ",",
        input.offered_format, ",", virtual_host_replay::bool_text(input.handshake), ",",
        virtual_host_replay::bool_text(input.verified), ",",
        virtual_host_replay::bool_text(input.pin_matches), ",",
        virtual_host_replay::bool_text(input.app_data), ",", input.observed_result);
    virtual_host_replay::begin_action(replay, str(input.label, "_observe"), "observe_a", args);
    state.session_a_selected = selected;
    state.session_a_set = selected_set;
    state.session_a_peer = input.peer_format;
    state.session_a_offer = input.offered_format;
    state.session_a_result = input.observed_result;
    state.session_a_app_data = input.app_data;
    virtual_host_replay::finish_action(replay, str(input.label, "_observe"), mixed_model_json(state));
}

fn replay_mixed_interleaving(bundle: i64, label: const u8[:],
    observed: MixedObservation, raw_first: bool) {
    let replay = saul::replay_start(bundle, "TlsMixedRpk");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var state = MixedModelState {
    };
    let init_label = str(label, "_init");
    virtual_host_replay::begin_init(replay, init_label, "[]", mixed_model_json(state));

    let default_set = if raw_first {
        10
    } else {
        20
    };
    let raw_peer = if observed.rpk_peer != 0 {
        1
    } else {
        0
    };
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

    let x509_peer = if observed.x509_handshake != 0 && observed.x509_leaf_api != 0 {
        2
    } else {
        0
    };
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
