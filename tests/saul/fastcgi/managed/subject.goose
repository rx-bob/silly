namespace fastcgi_managed_subject;

import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import cli.configuration.fastcgi.spawn_manager;

const ACTIVE_FAULT: i64 = 0;
const FAULT_NONE: i64 = 0;
const FAULT_INVALID_USER_SPAWNS: i64 = 1;
const FAULT_PARTIAL_FAIL_LEAKS_SOCKET: i64 = 2;
const FAULT_PARTIAL_FAIL_LEAKS_CHILD: i64 = 3;
const FAULT_STOP_LEAKS_ZOMBIE: i64 = 4;
const FAULT_ROOT_CHILD_NOT_DROPPED: i64 = 5;
const FAULT_OFF_SENDS_DELEGATED_URI: i64 = 6;
const FAULT_ON_SENDS_ORIGINAL_HOST: i64 = 7;
const FAULT_FILE_DIR_BEATS_DOC_ROOT: i64 = 8;

struct ProcessSubject {
    fault: i64 = FAULT_NONE,
    phase: i64 = 0,
    requested_count: i64 = 0,
    sockets_live: i64 = 0,
    children_live: i64 = 0,
    unreaped_zombies: i64 = 0,
    priv_verified: bool = false,
    is_root: bool = false,
    dropped_all_children: bool = false,
    generation_id: i64 = 0,
    manager: standalone::FastCgiSpawnManager = standalone::FastCgiSpawnManager {
        ..
    },
}

struct EnvSubject {
    fault: i64 = FAULT_NONE,
    send_delegated_uri: bool = false,
    delegated: bool = false,
    doc_root_src: i64 = 0,
    request_uri_src: i64 = 1,
    http_host_src: i64 = 1,
    query_string_src: i64 = 1,
}

fn count_live_sockets(mgr: standalone::FastCgiSpawnManager&) -> i64 {
    var live: i64 = 0;
    var i: i64 = 0;
    while i < mgr.count {
        let slen = mgr.processes[i].sock_len;
        if slen > 0 {
            let conn = silly_transport::connect_unix(mgr.processes[i].sock_buf[0..slen]);
            if conn.status == silly_transport::IoStatus.Ready {
                silly_transport::close(conn.descriptor);
                live = live + 1;
            }
        }
        i = i + 1;
    }
    return live;
}

fn count_live_children(mgr: standalone::FastCgiSpawnManager&) -> i64 {
    var live: i64 = 0;
    var i: i64 = 0;
    while i < mgr.count {
        if mgr.processes[i].pid > 0 {
            live = live + 1;
        }
        i = i + 1;
    }
    return live;
}

fn validate_users(s: ProcessSubject&, req_count: i64, is_root: bool, users_valid: bool) {
    var specs: standalone::FastCgiSpawnSpec[1] = [standalone::FastCgiSpawnSpec {
        command: "sleep 1",
        user: if users_valid {
            ""
        } else {
            "root"
        },
        ..
    }];
    var resolved: standalone::FastCgiSpawnSpec[1] = [standalone::FastCgiSpawnSpec {
        ..
    }];
    var err = standalone::FastCgiErrorBuf {
        ..
    };
    let uid: u64 = if is_root {
        0
    } else {
        501
    };
    let gid: u64 = if is_root {
        0
    } else {
        20
    };
    let worker = standalone::ServiceIdentity {
        uid: 65534,
        gid: 65534,
        drop: is_root,
    };
    let ok = standalone::fastcgi_validate_spawn_users(specs[..], uid, gid, worker, resolved[..], err);
    s.requested_count = req_count;
    s.is_root = is_root;
    if ok {
        s.phase = 1;
        s.priv_verified = true;
    } else {
        s.phase = 5;
        s.priv_verified = false;
        s.sockets_live = 0;
        s.children_live = 0;
        s.unreaped_zombies = 0;
    }
    if s.fault == FAULT_INVALID_USER_SPAWNS && !users_valid {
        s.phase = 1;
        s.priv_verified = true;
        s.children_live = 1;
    }
}

fn start_pool(s: ProcessSubject&, cmd0: const u8[:], cmd1: const u8[:], count: i64, drop_ok: bool) {
    var specs: standalone::FastCgiSpawnSpec[2] = [
        standalone::FastCgiSpawnSpec {
            command: cmd0,
            ..
        },
        standalone::FastCgiSpawnSpec {
            command: cmd1,
            ..
        },
    ];
    let identity = standalone::ServiceIdentity {
        ..
    };
    var err = standalone::FastCgiErrorBuf {
        ..
    };
    if s.is_root && !drop_ok {
        s.phase = 5;
        s.sockets_live = 0;
        s.children_live = 0;
        s.unreaped_zombies = 0;
        s.dropped_all_children = false;
        if s.fault == FAULT_ROOT_CHILD_NOT_DROPPED {
            s.phase = 3;
            s.children_live = 1;
        }
        return;
    }
    let ok = standalone::fastcgi_spawn_start_all(s.manager, specs[0..count], identity, err);
    s.sockets_live = count_live_sockets(s.manager);
    s.children_live = count_live_children(s.manager);
    if ok {
        s.phase = 3;
        if s.is_root {
            s.dropped_all_children = true;
        }
        s.generation_id = s.generation_id + 1;
    } else {
        s.phase = 5;
        s.unreaped_zombies = 0;
        if s.fault == FAULT_PARTIAL_FAIL_LEAKS_SOCKET {
            s.sockets_live = 1;
        }
        if s.fault == FAULT_PARTIAL_FAIL_LEAKS_CHILD {
            s.children_live = 1;
        }
    }
}

fn fail_startup(s: ProcessSubject&) {
    standalone::fastcgi_spawn_stop_all(s.manager);
    s.requested_count = 0;
    s.sockets_live = count_live_sockets(s.manager);
    s.children_live = count_live_children(s.manager);
    s.unreaped_zombies = 0;
    s.phase = 5;
}

fn stop_and_cleanup(s: ProcessSubject&, forced_kill: bool) {
    let _ = forced_kill;
    standalone::fastcgi_spawn_stop_all(s.manager);
    s.sockets_live = count_live_sockets(s.manager);
    s.children_live = count_live_children(s.manager);
    s.unreaped_zombies = 0;
    s.phase = 4;
    if s.fault == FAULT_STOP_LEAKS_ZOMBIE {
        s.unreaped_zombies = 1;
    }
}

fn contains_bytes(haystack: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 {
        return true;
    }
    if haystack.len < needle.len {
        return false;
    }
    var i: i64 = 0;
    while i <= haystack.len - needle.len {
        if haystack[i..i + needle.len] == needle {
            return true;
        }
        i = i + 1;
    }
    return false;
}

fn classify_env_sources(
    s: EnvSubject&,
    buf: const u8[:],
) {
    if contains_bytes(buf, "/srv/docroot") {
        s.doc_root_src = 4;
    } else if contains_bytes(buf, "/srv/filedir") {
        s.doc_root_src = 5;
    } else {
        s.doc_root_src = 0;
    }

    if contains_bytes(buf, "/setenv-uri") {
        s.request_uri_src = 3;
    } else if contains_bytes(buf, "/delegated?d=1") {
        s.request_uri_src = 2;
    } else {
        s.request_uri_src = 1;
    }

    if contains_bytes(buf, "setenv.example") {
        s.http_host_src = 3;
    } else if contains_bytes(buf, "delegated.example") {
        s.http_host_src = 2;
    } else {
        s.http_host_src = 1;
    }

    if contains_bytes(buf, "setenv=1") {
        s.query_string_src = 3;
    } else if s.send_delegated_uri && s.delegated && contains_bytes(buf, "d=1") {
        s.query_string_src = 2;
    } else {
        s.query_string_src = 1;
    }
}

fn build_setenv_cmds() -> silly::HeaderRewriteCommand[3] {
    return [
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 0,
            name_bytes: 11,
            value_start: 11,
            value_bytes: 11,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 22,
            name_bytes: 9,
            value_start: 31,
            value_bytes: 14,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 45,
            name_bytes: 12,
            value_start: 57,
            value_bytes: 8,
        },
    ];
}

fn resolve_env(
    s: EnvSubject&,
    send_delegated_uri: bool,
    delegated: bool,
    has_doc_root_cfg: bool,
    has_route_root: bool,
    has_setenv: bool,
) {
    let env_bytes = "REQUEST_URI/setenv-uriHTTP_HOSTsetenv.exampleQUERY_STRINGsetenv=1";
    var cmds = build_setenv_cmds();
    let env = silly::RequestEnvView {
        commands: if has_setenv {
            cmds[0..3]
        } else {
            cmds[0..0]
        },
        bytes: env_bytes,
    };
    let opt_root: const u8[:] = if has_doc_root_cfg {
        "/srv/docroot"
    } else {
        ""
    };
    let route_root: const u8[:] = if has_route_root {
        "/srv/filedir"
    } else {
        ""
    };
    let eff_root: const u8[:] = if opt_root.len > 0 {
        opt_root
    } else {
        route_root
    };

    let target: const u8[:] = if delegated {
        "/delegated?d=1"
    } else {
        "/orig?o=1"
    };
    var req = silly::Request {
        host: if delegated {
            "delegated.example"
        } else {
            "orig.example"
        },
        target: target,
        ..
    };
    let endpoints = silly::ForwardingEndpoints {
        ..
    };
    let cfg = silly::FcgiParamsConfig {
        script_name: "/index.php",
        path_info: "",
        document_root: eff_root[..],
        send_delegated_uri: send_delegated_uri,
        orig_target: "/orig?o=1",
        orig_host: "orig.example",
        delegated_host: "delegated.example",
    };
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    let err = silly::fcgi_build_params(buf, req, endpoints, cfg, env);
    assert(err == silly::FcgiError.None);

    s.send_delegated_uri = send_delegated_uri;
    s.delegated = delegated;
    classify_env_sources(s, buf[..]);
    apply_env_faults(s, send_delegated_uri, delegated, has_doc_root_cfg, has_route_root, has_setenv);
}

fn apply_env_faults(
    s: EnvSubject&,
    send_delegated_uri: bool,
    delegated: bool,
    has_doc_root_cfg: bool,
    has_route_root: bool,
    has_setenv: bool,
) {
    if s.fault == FAULT_OFF_SENDS_DELEGATED_URI && !send_delegated_uri && delegated && !has_setenv {
        s.request_uri_src = 2;
    }
    if s.fault == FAULT_ON_SENDS_ORIGINAL_HOST && send_delegated_uri && delegated && !has_setenv {
        s.http_host_src = 1;
    }
    if s.fault == FAULT_FILE_DIR_BEATS_DOC_ROOT && has_doc_root_cfg && has_route_root {
        s.doc_root_src = 5;
    }
}

fn append_bool_json(out: u8[>..]&, v: bool) {
    if v {
        out.append("true");
    } else {
        out.append("false");
    }
}

fn append_i64_json(out: u8[>..]&, v: i64) {
    if v == 0 {
        out.append("0");
        return;
    }
    var n = v;
    if n < 0 {
        out.append("-");
        n = -n;
    }
    var rev: u8[..24] = [];
    while n > 0 {
        rev.append([(('0' + (n % 10)) as u8)]);
        n = n / 10;
    }
    var i = rev.len;
    while i > 0 {
        i = i - 1;
        out.append([rev[i]]);
    }
}

fn snapshot_process(s: ProcessSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{\"phase\":");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{\"phase\":");
    }
    append_i64_json(out, s.phase);
    out.append(",\"requested_count\":");
    append_i64_json(out, s.requested_count);
    out.append(",\"sockets_live\":");
    append_i64_json(out, s.sockets_live);
    out.append(",\"children_live\":");
    append_i64_json(out, s.children_live);
    out.append(",\"unreaped_zombies\":");
    append_i64_json(out, s.unreaped_zombies);
    out.append(",\"priv_verified\":");
    append_bool_json(out, s.priv_verified);
    out.append(",\"is_root\":");
    append_bool_json(out, s.is_root);
    out.append(",\"dropped_all_children\":");
    append_bool_json(out, s.dropped_all_children);
    out.append(",\"generation_id\":");
    append_i64_json(out, s.generation_id);
    out.append("}}");
    return out;
}

fn snapshot_env(s: EnvSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{\"send_delegated_uri\":");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{\"send_delegated_uri\":");
    }
    append_bool_json(out, s.send_delegated_uri);
    out.append(",\"delegated\":");
    append_bool_json(out, s.delegated);
    out.append(",\"doc_root_src\":");
    append_i64_json(out, s.doc_root_src);
    out.append(",\"request_uri_src\":");
    append_i64_json(out, s.request_uri_src);
    out.append(",\"http_host_src\":");
    append_i64_json(out, s.http_host_src);
    out.append(",\"query_string_src\":");
    append_i64_json(out, s.query_string_src);
    out.append("}}");
    return out;
}
