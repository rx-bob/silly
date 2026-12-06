namespace virtual_host_sni;

import saul from "../../../../../../../saul.goose";
import sni_plans from "../sni_plans";
import sni_projection from "../sni_projection";
import sni_types from "../sni_types";
import virtual_host_replay from "../../virtual-host/replay";

import tls.hosts.tls_hosts;
import tls.tls;

fn probe_and_replay_sni(bundle: i64, ctx_handle: i64, ca_path: const u8[:], pc: SniProbeCase) {
    let replay = saul::replay_start(bundle, "SniSelection");
    assert(replay != 0);
    defer saul::replay_free(replay);

    let init_args = str("[", pc.accepting_listener, ",true,",
        virtual_host_replay::option_nat_json(pc.has_def, pc.def_cred), ",",
        virtual_host_replay::option_nat_json(true, pc.first_cred), "]");
    virtual_host_replay::begin_init(replay, pc.label, init_args, sni_sel_state_json(SniSelState {
            accepting_listener: pc.accepting_listener,
            has_def: pc.has_def,
            def_cred: pc.def_cred,
            first_cred: pc.first_cred,
            ..
        }));

    let args = if pc.action_name == "select_known_sni" {
        str("1,", pc.matched_listener, ",",
            virtual_host_replay::option_nat_json(pc.has_matched_cred, pc.matched_cred))
    } else {
        str("")
    };
    virtual_host_replay::begin_action(replay, pc.label, pc.action_name, args);
    let obs_cred = vh_tls_probe_sni(ctx_handle, ca_path, pc.sni_name);
    assert(obs_cred >= 0);
    let ok = obs_cred > 0;
    let obs_list = listener_id_for_cred(obs_cred);
    if obs_cred != pc.expected_cred {
        print("production mismatch ", pc.label, " expected cred ", pc.expected_cred, " actual ", obs_cred);
        assert(false);
    }
    virtual_host_replay::finish_action(replay, pc.label, sni_sel_state_json(SniSelState {
            accepting_listener: pc.accepting_listener,
            has_def: pc.has_def,
            def_cred: pc.def_cred,
            first_cred: pc.first_cred,
            has_sel_cred: ok,
            sel_cred: obs_cred,
            has_sel_list: ok,
            sel_list: obs_list,
            handshake_ok: ok,
            ..
        }));

    if ok {
        let http_label = str(pc.label, "_http_switch");
        virtual_host_replay::step_action(replay, http_label, "select_http_scope", "20",
            sni_sel_state_json(SniSelState {
                accepting_listener: pc.accepting_listener,
                has_def: pc.has_def,
                def_cred: pc.def_cred,
                first_cred: pc.first_cred,
                has_sel_cred: ok,
                sel_cred: obs_cred,
                has_sel_list: ok,
                sel_list: obs_list,
                handshake_ok: ok,
                has_http: true,
                http_scope: 20,
            }));
    }
    print("sni selection case passed: ", pc.label, " cred=", obs_cred);
}

fn verify_sni_with_default(bundle: i64, ca_pem: const u8[:],
    creds1: const silly_tls::Certificate[:], binds1: const silly_tls::Binding[:]) {
    var ctx_def, err_def = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: creds1,
            bindings: binds1,
            default: 1,
        }, silly_tls::Policy {
        });
    assert(err_def.field == silly_tls::PolicyField.None);
    assert(ctx_def.handle != 0);
    defer silly_tls::free_context(ctx_def);

    let cases: SniProbeCase[4] = [
        SniProbeCase {
            label: "sni_def_known_api",
            accepting_listener: 1,
            has_def: true,
            def_cred: 20,
            first_cred: 10,
            sni_name: "api.example.com",
            action_name: "select_known_sni",
            matched_listener: 1,
            has_matched_cred: true,
            matched_cred: 10,
            expected_cred: 10,
        },
        SniProbeCase {
            label: "sni_def_known_norm",
            accepting_listener: 1,
            has_def: true,
            def_cred: 20,
            first_cred: 10,
            sni_name: "API.EXAMPLE.COM.",
            action_name: "select_known_sni",
            matched_listener: 1,
            has_matched_cred: true,
            matched_cred: 10,
            expected_cred: 10,
        },
        SniProbeCase {
            label: "sni_def_absent",
            accepting_listener: 1,
            has_def: true,
            def_cred: 20,
            first_cred: 10,
            sni_name: "",
            action_name: "select_absent_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 20,
        },
        SniProbeCase {
            label: "sni_def_unknown",
            accepting_listener: 1,
            has_def: true,
            def_cred: 20,
            first_cred: 10,
            sni_name: "unknown.example.com",
            action_name: "select_unknown_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 20,
        },
    ];
    for c in cases {
        probe_and_replay_sni(bundle, ctx_def.handle, ca_pem, c);
    }
}

fn verify_sni_no_default(bundle: i64, ca_pem: const u8[:],
    creds1: const silly_tls::Certificate[:], binds1: const silly_tls::Binding[:]) {
    var ctx_nodef, err_nodef = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: creds1,
            bindings: binds1,
            default: -1,
        }, silly_tls::Policy {
        });
    assert(err_nodef.field == silly_tls::PolicyField.None);
    assert(ctx_nodef.handle != 0);
    defer silly_tls::free_context(ctx_nodef);

    let cases: SniProbeCase[4] = [
        SniProbeCase {
            label: "sni_nodef_known_web",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "web.example.com",
            action_name: "select_known_sni",
            matched_listener: 1,
            has_matched_cred: true,
            matched_cred: 20,
            expected_cred: 20,
        },
        SniProbeCase {
            label: "sni_nodef_absent_fails",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "",
            action_name: "select_absent_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 0,
        },
        SniProbeCase {
            label: "sni_nodef_unknown_fails",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "unknown.example.com",
            action_name: "select_unknown_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 0,
        },
        SniProbeCase {
            label: "sni_nodef_cross_listener_fails",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "admin.internal",
            action_name: "select_known_sni",
            matched_listener: 2,
            has_matched_cred: true,
            matched_cred: 30,
            expected_cred: 0,
        },
    ];
    for c in cases {
        probe_and_replay_sni(bundle, ctx_nodef.handle, ca_pem, c);
    }
}
