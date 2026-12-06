// SniMapPlan and SniSelection Saul replays against silly_tls and real OpenSSL handshakes.
namespace virtual_host_sni;

import saul from "../../../saul.goose";
import tls from "../../tls";
import tls_hosts from "../../tls/hosts";

import.virtual_host_replay;

enum ProjectionRoute {
    Api,
    Web,
    HttpOnly,
}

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

struct ProjectionReplayState {
    accepting_listener: i64,
    has_port: bool = false,
    local_port: i64 = 0,
    query_name: i64,
    has_match: bool = false,
    has_selected: bool = false,
    selected_credential: i64 = 0,
    has_first_source: bool = false,
    first_source: i64 = 0,
    has_conflict: bool = false,
    has_conflict_index: bool = false,
    conflict_index: i64 = 0,
    has_conflict_detail: bool = false,
    conflict_detail: i64 = 0,
    resolved: bool = false,
    has_result: bool = false,
    result_credential: i64 = 0,
    used_default: bool = false,
    handshake_ok: bool = false,
}

// Test-model projection mirrors the single-member Saul declaration relation:
// an exact host row resolves only through its listener/scope identity entry.
fn model_project_sni(declarations: const silly::HostDeclaration[:],
    identities: const silly_tls::HostIdentity[:], listener_id: i64, local_port: i64,
    sni_name: const u8[:]) -> i64 {
    var normalized_query: u8[255] = [0; 255];
    let query = silly::parse_request_authority(sni_name, normalized_query);
    if !query.valid || query.ip_literal || query.key_len == 0 {
        return -1;
    }
    var result: i64 = -1;
    for declaration in declarations {
        if declaration.listener_id != listener_id {
            continue;
        }
        var normalized: u8[255] = [0; 255];
        let parsed = silly::parse_host_binding(declaration.authority, normalized);
        if !parsed.valid || parsed.wildcard || parsed.ip_literal || parsed.key_len == 0 {
            continue;
        }
        if parsed.port >= 0 && (local_port <= 0 || parsed.port != local_port) {
            continue;
        }
        if parsed.key_len != query.key_len || normalized[..parsed.key_len] != normalized_query[..query.key_len] {
            continue;
        }
        for identity in identities {
            if identity.listener_id == listener_id && identity.scope == declaration.scope {
                if result >= 0 && result != identity.certificate {
                    return -2;
                }
                result = identity.certificate;
                break;
            }
        }
    }
    return result;
}

fn projection_state_json(state: ProjectionReplayState) -> u8[>..] {
    return str("{\"accepting_listener\":", state.accepting_listener,
        ",\"local_port\":", virtual_host_replay::option_nat_json(state.has_port, state.local_port),
        ",\"query_name\":", state.query_name,
        ",\"has_match\":", virtual_host_replay::bool_text(state.has_match),
        ",\"selected_credential\":", virtual_host_replay::option_nat_json(state.has_selected, state.selected_credential),
        ",\"first_source\":", virtual_host_replay::option_nat_json(state.has_first_source, state.first_source),
        ",\"has_conflict\":", virtual_host_replay::bool_text(state.has_conflict),
        ",\"conflict_index\":", virtual_host_replay::option_nat_json(state.has_conflict_index, state.conflict_index),
        ",\"conflict_detail\":", virtual_host_replay::option_nat_json(state.has_conflict_detail, state.conflict_detail),
        ",\"resolved\":", virtual_host_replay::bool_text(state.resolved),
        ",\"resolved_credential\":", virtual_host_replay::option_nat_json(state.has_result, state.result_credential),
        ",\"used_default\":", virtual_host_replay::bool_text(state.used_default),
        ",\"handshake_ok\":", virtual_host_replay::bool_text(state.handshake_ok), "}");
}

fn projection_binding_json(listener: i64, scope: i64, name: i64, has_port: bool,
    port: i64, wildcard: bool, ip_literal: bool) -> u8[>..] {
    return str("{\"$args\":[", listener, ",", scope, ",", name, ",",
        virtual_host_replay::option_nat_json(has_port, port), ",",
        virtual_host_replay::bool_text(wildcard), ",",
        virtual_host_replay::bool_text(ip_literal), "],\"$variant\":\"binding\"}");
}

fn host_identity_json(listener: i64, scope: i64, credential: i64) -> u8[>..] {
    let identity = str("{\"$args\":[", listener, ",", scope, ",", credential,
        "],\"$variant\":\"identity\"}");
    return virtual_host_replay::option_raw_json(true, identity);
}

fn replay_conflict_fold(bundle: i64, expected_index: i64, expected_detail: i64) {
    let replay = saul::replay_start(bundle, "SniProjection");
    assert(replay != 0);
    defer saul::replay_free(replay);
    let initial = ProjectionReplayState {
        accepting_listener: 1,
        query_name: 46,
    };
    virtual_host_replay::begin_init(replay, "host_projection_conflict_fold", "[1,{\"$args\":[],\"$variant\":\"none\"},46]", projection_state_json(initial));
    let ignored = str(projection_binding_json(1, 7, 40, false, 0, false, false), ",",
        host_identity_json(1, 7, 0), ",0");
    virtual_host_replay::step_action(replay, "host_projection_conflict_fold", "project_row", ignored,
        projection_state_json(initial));
    let first_args = str(projection_binding_json(1, 7, 46, false, 0, false, false), ",",
        host_identity_json(1, 7, 0), ",1");
    let selected = ProjectionReplayState {
        accepting_listener: 1,
        query_name: 46,
        has_match: true,
        has_selected: true,
        selected_credential: 0,
        has_first_source: true,
        first_source: 1,
    };
    virtual_host_replay::step_action(replay, "host_projection_conflict_fold", "project_row", first_args,
        projection_state_json(selected));
    let conflict_args = str(projection_binding_json(1, 8, 46, false, 0, false, false), ",",
        host_identity_json(1, 8, 1), ",2");
    let conflicted = ProjectionReplayState {
        accepting_listener: 1,
        query_name: 46,
        has_match: true,
        has_selected: true,
        selected_credential: 0,
        has_first_source: true,
        first_source: 1,
        has_conflict: true,
        has_conflict_index: true,
        conflict_index: 2,
        has_conflict_detail: true,
        conflict_detail: 1,
    };
    assert(expected_index == conflicted.conflict_index && expected_detail == conflicted.conflict_detail);
    virtual_host_replay::step_action(replay, "host_projection_conflict_fold", "project_row", conflict_args,
        projection_state_json(conflicted));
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

fn verify_projected_conflict_replay(bundle: i64, certs_dir: const u8[:]) {
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    let credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate { chain: api_pem, key: api_key },
        silly_tls::Certificate { chain: web_pem, key: web_key },
    ];
    let declarations: silly::HostDeclaration[3] = [
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "api.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "conflict.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "web", authority: "CONFLICT.EXAMPLE.COM." },
    ];
    let identities: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity { listener_id: 1, scope: "api", certificate: 0 },
        silly_tls::HostIdentity { listener_id: 1, scope: "web", certificate: 1 },
    ];
    var route_entries: silly::RouteEntry<ProjectionRoute>[>..] = [];
    var route_segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var route_router = silly::Router<ProjectionRoute> {
        entries: route_entries,
        segments: route_segments,
        bytes: route_bytes,
        ..
    };
    route_router.host("api") { api => api.get("/api", ProjectionRoute.Api); };
    route_router.host("web") { web => web.get("/web", ProjectionRoute.Web); };
    let route_plan = silly::prepare(route_router);
    assert(route_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(route_plan);
    // Saul's table function treats both authorities as the same normalized SNI
    // key and rejects the table because the rows select different credentials.
    let model_result = model_project_sni(declarations, identities, 1, -1,
        "conflict.example.com");
    assert(model_result == -2);

    let replay = saul::replay_start(bundle, "SniMapPlan");
    assert(replay != 0);
    defer saul::replay_free(replay);
    let init_flags = SniPlanFlags {
    };
    virtual_host_replay::begin_init(replay, "host_projection_conflict", "[]",
        sni_plan_state_json(false, init_flags));
    let conflict_flags = SniPlanFlags { conflict: true, .. };
    virtual_host_replay::step_action(replay, "host_projection_conflict", "configure",
        "true,false,false", sni_plan_state_json(true, conflict_flags));
    virtual_host_replay::begin_action(replay, "host_projection_conflict", "reject_preparation", "");
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, declarations, identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(context.handle == 0);
    assert(error.field == silly_tls::PolicyField.Duplicate && error.index == 2 && error.detail == 1);
    replay_conflict_fold(bundle, error.index, error.detail);
    let rejected = SniPlanFlags {
        conflict: true,
        published: false,
        error_code: 1,
        ..
    };
    virtual_host_replay::finish_action(replay, "host_projection_conflict",
        sni_plan_state_json(true, rejected));
    print("production projection case passed: host_projection_conflict");
}

fn verify_projected_host_eligibility(bundle: i64, certs_dir: const u8[:], ca_pem: const u8[:]) {
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let credentials: silly_tls::Certificate[1] = [
        silly_tls::Certificate {
            chain: api_pem,
            key: api_key,
        },
    ];
    let identities: silly_tls::HostIdentity[1] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "api",
            certificate: 0,
        },
    ];
    var route_entries: silly::RouteEntry<ProjectionRoute>[>..] = [];
    var route_segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var route_router = silly::Router<ProjectionRoute> {
        entries: route_entries,
        segments: route_segments,
        bytes: route_bytes,
        ..
    };
    route_router.host("api") { api => api.get("/api", ProjectionRoute.Api); };
    route_router.host("http_only") { http => http.get("/http", ProjectionRoute.HttpOnly); };
    let route_plan = silly::prepare(route_router);
    assert(route_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(route_plan);
    let listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var listener_descriptor = listener.descriptor;
    defer silly_transport::close(listener_descriptor);
    let actual_port = silly_transport::local_port(listener.descriptor);
    assert(actual_port.status == silly_transport::IoStatus.Ready && actual_port.count > 0);
    let actual_port_text = str("port.example.com:", actual_port.count);
    let declarations: silly::HostDeclaration[5] = [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "api.example.com",
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: actual_port_text,
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "http_only",
            authority: "*.example.com",
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "127.0.0.1",
        },
        silly::HostDeclaration {
            listener_id: 2,
            scope: "api",
            authority: "other.example.com",
        },
    ];

    let expected_port_cred = model_project_sni(declarations, identities, 1, actual_port.count,
        "port.example.com");
    assert(expected_port_cred == 0);
    let actual_context, actual_error = silly_tls_hosts::prepare_host_certificates(
        silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, declarations, identities, registry, 1, actual_port.count, silly_tls::Policy {
        });
    assert(actual_error.field == silly_tls::PolicyField.None && actual_context.handle != 0);
    defer silly_tls::free_context(actual_context);
    probe_and_replay_sni(bundle, actual_context.handle, ca_pem, SniProbeCase {
        label: "sni_projected_matching_local_port",
        accepting_listener: 1,
        has_def: false,
        def_cred: 0,
        first_cred: 10,
        sni_name: "port.example.com",
        action_name: "select_known_sni",
        matched_listener: 1,
        has_matched_cred: true,
        matched_cred: 10,
        expected_cred: 10,
    });
    let foreign_listener_model = model_project_sni(declarations, identities, 1,
        actual_port.count, "other.example.com");
    assert(foreign_listener_model == -1);
    probe_and_replay_sni(bundle, actual_context.handle, ca_pem, SniProbeCase {
        label: "sni_projected_other_listener_excluded",
        accepting_listener: 1,
        has_def: false,
        def_cred: 0,
        first_cred: 10,
        sni_name: "other.example.com",
        action_name: "select_unknown_sni",
        matched_listener: 0,
        has_matched_cred: false,
        matched_cred: 0,
        expected_cred: 0,
    });

    // A concrete listener on another port and an unbound port-0 listener both
    // exclude this name while retaining the portless API declaration.
    let wrong_port = actual_port.count - 1;
    assert(wrong_port > 0);
    for port_case in [wrong_port, -1] {
        let expected = model_project_sni(declarations, identities, 1, port_case,
            "port.example.com");
        assert(expected == -1);
        let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls::Certificates {
                credentials: credentials,
                default: -1,
            }, declarations, identities, registry, 1, port_case, silly_tls::Policy {
            });
        assert(error.field == silly_tls::PolicyField.None && context.handle != 0);
        probe_and_replay_sni(bundle, context.handle, ca_pem, SniProbeCase {
            label: if port_case < 0 { "sni_projected_ephemeral_excludes_port" } else { "sni_projected_wrong_port_excluded" },
            accepting_listener: 1,
            has_def: false,
            def_cred: 0,
            first_cred: 10,
            sni_name: "port.example.com",
            action_name: "select_unknown_sni",
            matched_listener: 0,
            has_matched_cred: false,
            matched_cred: 0,
            expected_cred: 0,
        });
        silly_tls::free_context(context);
    }

    // HTTP-only declarations stay valid in the table; their wildcard pattern
    // and the API IP literal do not become SNI entries.
    let portless_cred = model_project_sni(declarations, identities, 1, -1,
        "api.example.com");
    assert(portless_cred == 0);
    let default_context, default_error = silly_tls_hosts::prepare_host_certificates(
        silly_tls::Certificates {
            credentials: credentials,
            default: 0,
        }, declarations, identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(default_error.field == silly_tls::PolicyField.None && default_context.handle != 0);
    defer silly_tls::free_context(default_context);
    probe_and_replay_sni(bundle, default_context.handle, ca_pem, SniProbeCase {
        label: "sni_projected_explicit_default_unknown",
        accepting_listener: 1,
        has_def: true,
        def_cred: 10,
        first_cred: 10,
        sni_name: "unknown.example.com",
        action_name: "select_unknown_sni",
        matched_listener: 0,
        has_matched_cred: false,
        matched_cred: 0,
        expected_cred: 10,
    });

    let dangling: silly_tls::HostIdentity[1] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "missing",
            certificate: 0,
        },
    ];
    let _, dangling_error = silly_tls_hosts::prepare_host_certificates(silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, declarations, dangling, registry, 1, -1, silly_tls::Policy {
        });
    assert(dangling_error.field == silly_tls::PolicyField.Limit && dangling_error.index == 0);

    // Both sides of the TLS association agree with each other, but the
    // prepared router has no "missing" scope. Publication must reject this
    // declaration before a TLS context is returned.
    let undeclared_scope_hosts: silly::HostDeclaration[1] = [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "missing",
            authority: "missing.example.com",
        },
    ];
    let undeclared_scope_identity: silly_tls::HostIdentity[1] = [
        silly_tls::HostIdentity {
            listener_id: 1,
            scope: "missing",
            certificate: 0,
        },
    ];
    let _, undeclared_scope_error = silly_tls_hosts::prepare_host_certificates(
        silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, undeclared_scope_hosts, undeclared_scope_identity, registry, 1, -1,
        silly_tls::Policy {
        });
    assert(undeclared_scope_error.field == silly_tls::PolicyField.Limit
        && undeclared_scope_error.index == 0);

    let _, default_error_bad = silly_tls_hosts::prepare_host_certificates(silly_tls::Certificates {
            credentials: credentials,
            default: 4,
        }, declarations, identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(default_error_bad.field == silly_tls::PolicyField.Limit && default_error_bad.index == 4);

    let explicit_bindings: silly_tls::Binding[1] = [
        silly_tls::Binding { name: "explicit.example.com", certificate: 0 },
    ];
    let _, explicit_error = silly_tls_hosts::prepare_host_certificates(silly_tls::Certificates {
            credentials: credentials,
            bindings: explicit_bindings,
            default: -1,
        }, declarations, identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(explicit_error.field == silly_tls::PolicyField.Limit && explicit_error.index == 0);

    var overflow_declarations: silly::HostDeclaration[17] = [
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-00.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-01.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-02.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-03.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-04.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-05.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-06.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-07.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-08.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-09.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-10.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-11.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-12.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-13.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-14.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-15.example.com" },
        silly::HostDeclaration { listener_id: 1, scope: "api", authority: "host-16.example.com" },
    ];
    let _, overflow_error = silly_tls_hosts::prepare_host_certificates(silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, overflow_declarations, identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(overflow_error.field == silly_tls::PolicyField.Limit && overflow_error.index == 16);
    var dedup_declarations = overflow_declarations;
    dedup_declarations[16] = silly::HostDeclaration {
        listener_id: 1,
        scope: "api",
        authority: "HOST-00.EXAMPLE.COM.",
    };
    let dedup_context, dedup_error = silly_tls_hosts::prepare_host_certificates(
        silly_tls::Certificates {
            credentials: credentials,
            default: -1,
        }, dedup_declarations, identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(dedup_error.field == silly_tls::PolicyField.None && dedup_context.handle != 0);
    silly_tls::free_context(dedup_context);
}

fn verify_sni_selections(bundle: i64, certs_dir: const u8[:]) {
    let ca_pem = str(certs_dir, "/ca.pem");
    let api_pem = str(certs_dir, "/api.pem");
    let api_key = str(certs_dir, "/api.key");
    let web_pem = str(certs_dir, "/web.pem");
    let web_key = str(certs_dir, "/web.key");
    let admin_pem = str(certs_dir, "/admin.pem");
    let admin_key = str(certs_dir, "/admin.key");
    var route_entries: silly::RouteEntry<ProjectionRoute>[>..] = [];
    var route_segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var route_router = silly::Router<ProjectionRoute> {
        entries: route_entries,
        segments: route_segments,
        bytes: route_bytes,
        ..
    };
    route_router.host("api") { api => api.get("/api", ProjectionRoute.Api); };
    route_router.host("web") { web => web.get("/web", ProjectionRoute.Web); };
    let route_plan = silly::prepare(route_router);
    assert(route_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(route_plan);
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
    let declared_ctx, declared_err = silly_tls_hosts::prepare_host_certificates(
        silly_tls::Certificates {
            credentials: creds1,
            default: -1,
        }, declared_hosts, declared_identities, registry, 1, -1, silly_tls::Policy {
        });
    assert(declared_err.field == silly_tls::PolicyField.None);
    assert(declared_ctx.handle != 0);
    defer silly_tls::free_context(declared_ctx);
    // Compute Saul's expected SNI member from the same declaration and its
    // (listener, scope) identity association before observing the peer leaf.
    let projected_index = model_project_sni(declared_hosts, declared_identities, 1, -1,
        "alt.example.com");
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
    verify_projected_host_eligibility(bundle, certs_dir, ca_pem);
    verify_projected_conflict_replay(bundle, certs_dir);
}
