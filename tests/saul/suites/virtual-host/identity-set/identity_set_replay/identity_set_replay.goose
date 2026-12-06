namespace virtual_host_identity_set;

import saul from "../../../../../../../saul.goose";
import virtual_host_replay from "../../virtual-host/replay";

import tls.tls;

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

struct IdentityReplayCase {
    bundle: i64,
    label: const u8[:],
    cert: silly_tls::Certificate,
    member_count: i64,
    primary_family: i64,
    alternate_family: i64,
    expected_field: silly_tls::PolicyField,
    expected_index: i64,
    expected_member: i64,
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

fn replay_case(test_case: IdentityReplayCase) {
    let replay = saul::replay_start(test_case.bundle, "TlsIdentitySet");
    assert(replay != 0);
    defer saul::replay_free(replay);

    var state = IdentityState {
    };
    virtual_host_replay::begin_init(replay, test_case.label, "[]", state_json(state));
    let configure_args = str(test_case.member_count, ",", test_case.primary_family, ",",
        test_case.alternate_family);
    let configured = IdentityState {
        configured: true,
        member_count: test_case.member_count,
        primary_family: test_case.primary_family,
        alternate_family: test_case.alternate_family,
        ..
    };
    virtual_host_replay::step_action(replay, test_case.label, "configure", configure_args,
        state_json(configured));

    let bindings: silly_tls::Binding[1] = [silly_tls::Binding {
            name: "identity.example.com",
            certificate: 0,
        }];
    var ctx, error = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: [test_case.cert],
            bindings: bindings,
            default: -1,
        }, silly_tls::Policy {
        });
    defer silly_tls::free_context(ctx);
    assert(error.field == test_case.expected_field);
    assert(error.index == test_case.expected_index);
    assert(error.detail == test_case.expected_member);

    let primary_ok = !(error.field == silly_tls::PolicyField.Credential && error.detail == 0);
    state = IdentityState {
        configured: true,
        member_count: test_case.member_count,
        primary_family: test_case.primary_family,
        alternate_family: test_case.alternate_family,
        primary_loaded: primary_ok,
        load_failed: !primary_ok,
        failing_member: 0,
        ..
    };
    virtual_host_replay::step_action(replay, test_case.label, "load_primary",
        virtual_host_replay::bool_text(primary_ok), state_json(state));

    if test_case.member_count == 2 && primary_ok &&
    test_case.primary_family != test_case.alternate_family {
        let alternate_ok = error.field == silly_tls::PolicyField.None;
        state.alternate_loaded = alternate_ok;
        state.load_failed = !alternate_ok;
        state.failing_member = 1;
        virtual_host_replay::step_action(replay, test_case.label, "load_alternate",
            virtual_host_replay::bool_text(alternate_ok), state_json(state));
    }

    if error.field == silly_tls::PolicyField.None {
        state.published = true;
        virtual_host_replay::step_action(replay, test_case.label, "publish", "", state_json(state));
        assert(ctx.handle != 0);
    } else {
        virtual_host_replay::step_action(replay, test_case.label, "reject_preparation", "",
            state_json(state));
        assert(ctx.handle == 0);
    }
    print("identity set case passed: ", test_case.label);
}

fn replay_choice(bundle: i64, label: const u8[:], selected: i64, peer: i64,
    listener: i64, observed: i64) {
    let replay = saul::replay_start(bundle, "TlsIdentityChoice");
    assert(replay != 0);
    defer saul::replay_free(replay);
    let compatible = (selected == 1 || selected == 3) && (peer == 1 || peer == 3) &&
    (listener == 1 || listener == 3)
        || (selected == 2 || selected == 3) && (peer == 2 || peer == 3) &&
    (listener == 2 || listener == 3);
    let success = observed == 1 || observed == 2;
    let initial_state = str(
        "{\"selected_set\":0,\"peer_families\":0,",
        "\"listener_families\":0,\"observed_family\":0,",
        "\"handshake_ok\":false}");
    virtual_host_replay::begin_init(replay, label, "[]", initial_state);
    let configure_args = str(selected, ",", peer, ",", listener);
    let configured_state = str("{\"selected_set\":", selected,
        ",\"peer_families\":", peer, ",\"listener_families\":", listener,
        ",\"observed_family\":0,\"handshake_ok\":false}");
    virtual_host_replay::step_action(replay, label, "configure_choice", configure_args,
        configured_state);
    if success {
        assert(compatible);
        assert(selected == 3 || observed == selected);
        let action = if observed == 1 {
            "choose_rsa"
        } else {
            "choose_ec"
        };
        virtual_host_replay::step_action(replay, label, action, "",
            str("{\"selected_set\":", selected,
            ",\"peer_families\":", peer, ",\"listener_families\":", listener,
            ",\"observed_family\":", observed, ",\"handshake_ok\":true}"));
    } else {
        assert(!compatible);
        assert(observed == 0);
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
