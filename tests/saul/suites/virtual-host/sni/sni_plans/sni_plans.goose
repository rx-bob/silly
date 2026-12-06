namespace virtual_host_sni;

import saul from "../../../../../../../saul.goose";
import sni_projection from "../sni_projection";
import sni_types from "../sni_types";
import virtual_host_replay from "../../virtual-host/replay";

import tls.hosts.tls_hosts;
import tls.tls;

fn replay_sni_plan_case(bundle: i64, label: const u8[:], certs: silly_tls::Certificates,
    flags: SniPlanFlags, expected_field: silly_tls::PolicyField) {
    let replay = saul::replay_start(bundle, "SniMapPlan");
    assert(replay != 0);
    defer saul::replay_free(replay);

    let init_flags = SniPlanFlags {
    };
    virtual_host_replay::begin_init(replay, label, "[]", sni_plan_state_json(false, init_flags));
    let cfg_args = str(virtual_host_replay::bool_text(flags.conflict), ",",
        virtual_host_replay::bool_text(flags.bad_key), ",",
        virtual_host_replay::bool_text(flags.bad_cred));
    virtual_host_replay::step_action(replay, label, "configure", cfg_args,
        sni_plan_state_json(true, flags));

    let sni_action = if expected_field == silly_tls::PolicyField.None {
        "prepare"
    } else {
        "reject_preparation"
    };
    virtual_host_replay::begin_action(replay, label, sni_action, "");
    var ctx, err = silly_tls::prepare_certificates(certs, silly_tls::Policy {
        });
    defer silly_tls::free_context(ctx);
    if err.field != expected_field {
        print("production mismatch ", label, " expected field ", expected_field, " actual ", err.field);
        assert(false);
    }
    var done = flags;
    done.published = err.field == silly_tls::PolicyField.None;
    done.error_code = if done.published {
        0
    } else {
        1
    };
    if done.published {
        assert(ctx.handle != 0);
    } else {
        assert(ctx.handle == 0);
    }
    virtual_host_replay::finish_action(replay, label, sni_plan_state_json(true, done));
    print("sni plan case passed: ", label);
}

fn verify_sni_plans_valid_and_dup(bundle: i64, valid_creds: const silly_tls::Certificate[:],
    valid_binds: const silly_tls::Binding[:]) {
    replay_sni_plan_case(bundle, "sni_valid_plan", silly_tls::Certificates {
            credentials: valid_creds,
            bindings: valid_binds,
            default: 1,
        }, SniPlanFlags {
        }, silly_tls::PolicyField.None);

    let dup_binds: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "API.EXAMPLE.COM.",
            certificate: 1
        },
    ];
    replay_sni_plan_case(bundle, "sni_duplicate_plan", silly_tls::Certificates {
            credentials: valid_creds,
            bindings: dup_binds,
            default: -1,
        }, SniPlanFlags {
            conflict: true,
            ..
        }, silly_tls::PolicyField.Duplicate);
}

fn verify_sni_plans_bad(bundle: i64, certs_dir: const u8[:], valid_creds: const silly_tls::Certificate[:],
    valid_binds: const silly_tls::Binding[:]) {
    let bad_key_binds: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "*.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "web.example.com",
            certificate: 1
        },
    ];
    replay_sni_plan_case(bundle, "sni_bad_key_plan", silly_tls::Certificates {
            credentials: valid_creds,
            bindings: bad_key_binds,
            default: -1,
        }, SniPlanFlags {
            bad_key: true,
            ..
        }, silly_tls::PolicyField.Name);

    let missing_pem = str(certs_dir, "/missing.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    let bad_creds: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: missing_pem,
            key: api_key
        },
        silly_tls::Certificate {
            chain: web_pem,
            key: web_key
        },
    ];
    replay_sni_plan_case(bundle, "sni_bad_cred_plan", silly_tls::Certificates {
            credentials: bad_creds,
            bindings: valid_binds,
            default: -1,
        }, SniPlanFlags {
            bad_cred: true,
            ..
        }, silly_tls::PolicyField.Credential);
}

fn verify_sni_plans(bundle: i64, certs_dir: const u8[:]) {
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    let valid_creds: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: api_pem,
            key: api_key
        },
        silly_tls::Certificate {
            chain: web_pem,
            key: web_key
        },
    ];
    let valid_binds: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "web.example.com",
            certificate: 1
        },
    ];
    verify_sni_plans_valid_and_dup(bundle, valid_creds, valid_binds);
    verify_sni_plans_bad(bundle, certs_dir, valid_creds, valid_binds);
}

fn listener_id_for_cred(cred: i64) -> i64 {
    if cred == 10 || cred == 20 {
        return 1;
    }
    if cred == 30 {
        return 2;
    }
    return 0;
}

fn sni_sel_state_json(st: SniSelState) -> u8[>..] {
    return str("{\"accepting_listener\":", st.accepting_listener,
        ",\"published\":", virtual_host_replay::bool_text(st.published),
        ",\"default_cred\":", virtual_host_replay::option_nat_json(st.has_def, st.def_cred),
        ",\"first_cred\":", virtual_host_replay::option_nat_json(st.has_first, st.first_cred),
        ",\"selected_cred\":", virtual_host_replay::option_nat_json(st.has_sel_cred, st.sel_cred),
        ",\"selected_listener\":", virtual_host_replay::option_nat_json(st.has_sel_list, st.sel_list),
        ",\"handshake_ok\":", virtual_host_replay::bool_text(st.handshake_ok),
        ",\"http_scope\":", virtual_host_replay::option_nat_json(st.has_http, st.http_scope), "}");
}
