namespace virtual_host_sni;

import saul from "../../../../../../../saul.goose";
import sni_types from "../sni_types";
import virtual_host_replay from "../../virtual-host/replay";

import tls.hosts.tls_hosts;
import tls.tls;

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
    let selected = virtual_host_replay::option_nat_json(state.has_selected, state.selected_credential);
    return str("{\"accepting_listener\":", state.accepting_listener,
        ",\"local_port\":", virtual_host_replay::option_nat_json(state.has_port, state.local_port),
        ",\"query_name\":", state.query_name,
        ",\"has_match\":", virtual_host_replay::bool_text(state.has_match),
        ",\"selected_credential\":", selected,
        ",\"first_source\":", virtual_host_replay::option_nat_json(state.has_first_source, state.first_source),
        ",\"has_conflict\":", virtual_host_replay::bool_text(state.has_conflict),
        ",\"conflict_index\":", virtual_host_replay::option_nat_json(state.has_conflict_index, state.conflict_index),
        ",\"conflict_detail\":", virtual_host_replay::option_nat_json(state.has_conflict_detail, state.conflict_detail),
        ",\"resolved\":", virtual_host_replay::bool_text(state.resolved),
        ",\"resolved_credential\":", virtual_host_replay::option_nat_json(state.has_result, state.result_credential),
        ",\"used_default\":", virtual_host_replay::bool_text(state.used_default),
        ",\"handshake_ok\":", virtual_host_replay::bool_text(state.handshake_ok), "}");
}

struct ProjectionBindingInput {
    listener: i64,
    scope: i64,
    name: i64,
    has_port: bool,
    port: i64,
    wildcard: bool,
    ip_literal: bool,
}

fn projection_binding_json(input: ProjectionBindingInput) -> u8[>..] {
    return str("{\"$args\":[", input.listener, ",", input.scope, ",", input.name, ",",
        virtual_host_replay::option_nat_json(input.has_port, input.port), ",",
        virtual_host_replay::bool_text(input.wildcard), ",",
        virtual_host_replay::bool_text(input.ip_literal), "],\"$variant\":\"binding\"}");
}

fn host_identity_json(listener: i64, scope: i64, credential: i64) -> u8[>..] {
    let identity = str("{\"$args\":[", listener, ",", scope, ",", credential,
        "],\"$variant\":\"identity\"}");
    return virtual_host_replay::option_raw_json(true, identity);
}

fn replay_conflict_prefix(replay: i64, initial: ProjectionReplayState) -> ProjectionReplayState {
    let ignored_binding = ProjectionBindingInput {
        listener: 1,
        scope: 7,
        name: 40,
        has_port: false,
        port: 0,
        wildcard: false,
        ip_literal: false,
    };
    let ignored = str(projection_binding_json(ignored_binding), ",",
        host_identity_json(1, 7, 0), ",0");
    virtual_host_replay::step_action(replay, "host_projection_conflict_fold", "project_row", ignored,
        projection_state_json(initial));
    let first_binding = ProjectionBindingInput {
        listener: 1,
        scope: 7,
        name: 46,
        has_port: false,
        port: 0,
        wildcard: false,
        ip_literal: false,
    };
    let first_args = str(projection_binding_json(first_binding), ",",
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
    return selected;
}

fn replay_conflict_fold(bundle: i64, expected_index: i64, expected_detail: i64) {
    let replay = saul::replay_start(bundle, "SniProjection");
    assert(replay != 0);
    defer saul::replay_free(replay);
    let initial = ProjectionReplayState {
        accepting_listener: 1,
        query_name: 46,
    };
    let initial_args = "[1,{\"$args\":[],\"$variant\":\"none\"},46]";
    virtual_host_replay::begin_init(
        replay,
        "host_projection_conflict_fold",
        initial_args,
        projection_state_json(initial));
    let selected = replay_conflict_prefix(replay, initial);
    let conflict_binding = ProjectionBindingInput {
        listener: 1,
        scope: 8,
        name: 46,
        has_port: false,
        port: 0,
        wildcard: false,
        ip_literal: false,
    };
    let conflict_args = str(projection_binding_json(conflict_binding), ",",
        host_identity_json(1, 8, 1), ",2");
    let conflicted = ProjectionReplayState {
        accepting_listener: selected.accepting_listener,
        query_name: selected.query_name,
        has_match: selected.has_match,
        has_selected: selected.has_selected,
        selected_credential: selected.selected_credential,
        has_first_source: selected.has_first_source,
        first_source: selected.first_source,
        has_conflict: true,
        has_conflict_index: true,
        conflict_index: 2,
        has_conflict_detail: true,
        conflict_detail: 1,
    };
    assert(expected_index == conflicted.conflict_index);
    assert(expected_detail == conflicted.conflict_detail);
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
