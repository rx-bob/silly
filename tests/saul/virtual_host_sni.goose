// SniMapPlan and SniSelection Saul replays against silly_tls and real OpenSSL handshakes.
namespace virtual_host_sni;

import saul from "../../../saul.goose";
import tls from "../../tls";

import.virtual_host_replay;

extern fn vh_tls_probe_sni(context_handle: i64, ca_path: const u8[:], sni_name: const u8[:]) -> i64;

struct SniPlanFlags {
    conflict: bool = false,
    bad_key: bool = false,
    bad_cred: bool = false,
    published: bool = false,
    error_code: i64 = 0,
}

struct SniProbeCase {
    label: const u8[:],
    accepting_listener: i64,
    has_def: bool,
    def_cred: i64,
    first_cred: i64,
    sni_name: const u8[:],
    action_name: const u8[:],
    matched_listener: i64,
    has_matched_cred: bool,
    matched_cred: i64,
    expected_cred: i64,
}

struct SniSelState {
    accepting_listener: i64,
    published: bool = true,
    has_def: bool = false,
    def_cred: i64 = 0,
    has_first: bool = true,
    first_cred: i64 = 0,
    has_sel_cred: bool = false,
    sel_cred: i64 = 0,
    has_sel_list: bool = false,
    sel_list: i64 = 0,
    handshake_ok: bool = false,
    has_http: bool = false,
    http_scope: i64 = 0,
}

// Test-model projection mirrors the single-member Saul declaration relation:
// an exact host row resolves only through its listener/scope identity entry.
fn model_project_host(declaration: silly::HostDeclaration,
    identities: const silly_tls::HostIdentity[:], listener_id: i64) -> i64 {
    if declaration.listener_id != listener_id {
        return -1;
    }
    for identity in identities {
        if identity.listener_id == listener_id && identity.scope == declaration.scope {
            return identity.certificate;
        }
    }
    return -1;
}

fn observed_credential_for_index(index: i64) -> i64 {
    if index == 0 {
        return 10;
    }
    if index == 1 {
        return 20;
    }
    return -1;
}

fn sni_plan_state_json(configured: bool, flags: SniPlanFlags) -> u8[>..] {
    return str("{\"configured\":", virtual_host_replay::bool_text(configured),
        ",\"has_conflict\":", virtual_host_replay::bool_text(flags.conflict),
        ",\"bad_key\":", virtual_host_replay::bool_text(flags.bad_key),
        ",\"bad_cred\":", virtual_host_replay::bool_text(flags.bad_cred),
        ",\"published\":", virtual_host_replay::bool_text(flags.published),
        ",\"error_code\":", flags.error_code, "}");
}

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

fn verify_sni_selections(bundle: i64, certs_dir: const u8[:]) {
    let ca_pem = str(certs_dir, "/ca.pem");
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    let admin_pem = str(certs_dir, "/admin.pem");
    let admin_key = str(certs_dir, "/admin.key");
    let creds1: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: api_pem,
            key: api_key
        },
        silly_tls::Certificate {
            chain: web_pem,
            key: web_key
        },
    ];
    let binds1: silly_tls::Binding[2] = [
        silly_tls::Binding {
            name: "api.example.com",
            certificate: 0
        },
        silly_tls::Binding {
            name: "web.example.com",
            certificate: 1
        },
    ];
    verify_sni_with_default(bundle, ca_pem, creds1, binds1);
    verify_sni_no_default(bundle, ca_pem, creds1, binds1);

    let declared_hosts: silly::HostDeclaration[3] = [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "api.example.com",
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "ALT.EXAMPLE.COM.",
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "web",
            authority: "web.example.com",
        },
    ];
    let declared_identities: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0,
        },
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "web",
            certificate: 1,
        },
    ];
    let declared_ctx, declared_err = silly_tls::prepare_host_certificates(
        silly_tls::Certificates {
            credentials: creds1,
            default: -1,
        }, declared_hosts, declared_identities, 1, silly_tls::Policy {
        });
    assert(declared_err.field == silly_tls::PolicyField.None);
    assert(declared_ctx.handle != 0);
    defer silly_tls::free_context(declared_ctx);
    // Compute Saul's expected SNI member from the same declaration and its
    // (listener, scope) identity association before observing the peer leaf.
    let projected_index = model_project_host(declared_hosts[1], declared_identities, 1);
    let projected_cred = observed_credential_for_index(projected_index);
    assert(projected_cred == 10);
    probe_and_replay_sni(bundle, declared_ctx.handle, ca_pem, SniProbeCase {
            label: "sni_declared_alias_projects_to_api_leaf",
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "alt.example.com",
            action_name: "select_known_sni",
            matched_listener: 1,
            has_matched_cred: projected_cred >= 0,
            matched_cred: projected_cred,
            expected_cred: projected_cred,
        });

    let creds2: silly_tls::Certificate[1] = [
        silly_tls::Certificate {
            chain: admin_pem,
            key: admin_key
        },
    ];
    let binds2: silly_tls::Binding[1] = [
        silly_tls::Binding {
            name: "admin.internal",
            certificate: 0
        },
    ];
    var ctx2, err2 = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: creds2,
            bindings: binds2,
            default: -1,
        }, silly_tls::Policy {
        });
    assert(err2.field == silly_tls::PolicyField.None);
    assert(ctx2.handle != 0);
    defer silly_tls::free_context(ctx2);

    probe_and_replay_sni(bundle, ctx2.handle, ca_pem, SniProbeCase {
            label: "sni_l2_known_admin",
            accepting_listener: 2,
            has_def: false,
            def_cred: 0,
            first_cred: 30,
            sni_name: "admin.internal",
            action_name: "select_known_sni",
            matched_listener: 2,
            has_matched_cred: true,
            matched_cred: 30,
            expected_cred: 30,
        });
}
