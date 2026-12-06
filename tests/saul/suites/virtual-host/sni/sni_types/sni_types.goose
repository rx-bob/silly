namespace virtual_host_sni;

import saul from "../../../../../../../saul.goose";

import tls.hosts.tls_hosts;
import tls.tls;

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
