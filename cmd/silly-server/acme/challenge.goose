namespace standalone;

import silly from "../../..";

import std;

import acme.store;
import activation;
import config;
import configuration.types;
import descriptor_budget;
import managed.supervisor;
import prepare;
import privilege;
import privilege_gate;

extern fn silly_acme_open_challenges(dir: const u8[:]) -> i64;

extern fn silly_acme_read_challenge(dir: i32, token: const u8[:], output: u8[:]) -> i64;

struct AcmeChallengeApp {
    directory: i32,
    hosts: const HostConfig[:],
}

fn acme_challenge_handler(ctx: silly::Context<AcmeChallengeApp, silly::NoStream> & , route: i64) {
    let prefix = "/.well-known/acme-challenge/";
    let raw = ctx.request.target;
    var normalized: u8[255] = [0; 255];
    let authority = silly::header(ctx.request, "host");
    let host = silly::parse_request_authority(authority.value, normalized);
    var allowed = false;
    if host.valid && !host.ip_literal {
        for candidate in ctx.app.hosts {
            if candidate.acme_name.len > 0 && candidate.acme_name == normalized[..host.key_len] {
                allowed = true;
                break;
            }
        }
    }
    if !allowed || ctx.request.method != "GET" || !starts_with(raw, prefix) {
        silly::respond_empty(ctx, 404);
        return;
    }
    let token = raw[prefix.len..];
    if token.len == 0 || token.len > 255 {
        silly::respond_empty(ctx, 404);
        return;
    }
    for byte in token {
        if !((byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z')
            || (byte >= '0' && byte <= '9') || byte == '_' || byte == '-') {
            silly::respond_empty(ctx, 404);
            return;
        }
    }
    var bytes: u8[4097] = [0; 4097];
    let length = silly_acme_read_challenge(ctx.app.directory, token, bytes);
    if length <= 0 {
        silly::respond_empty(ctx, 404);
        return;
    }
    silly::respond_text(ctx, 200, bytes[..length]);
}

fn acme_challenge_service(path: const u8[:], count: i64, control: silly_transport::Descriptor) -> bool {
    if !descriptor_startup_allowed(live_descriptor_budget(acme_challenge_descriptor_budget())) {
        write_stderr("silly-server: ACME challenge descriptor budget unavailable\n");
        return false;
    }
    var config = Config {
    };
    if !load_config(path, config).ok || !config.acme.enabled {
        return false;
    }
    var prepared = PreparedSite {
    };
    prepare_settings(prepared, config);
    let directory = acme_namespace(config.acme);
    prepared.acme_version = silly_acme_read_version(directory);
    if prepared.acme_version < 0 || !managed_candidate_settings(prepared, control, false) {
        write_stderr("silly-server: ACME challenge configuration changed; restart required\n");
        return false;
    }
    prepared.port = config.acme.challenge_port;
    prepared.retain_bind_service = false;
    let fd = silly_acme_open_challenges(str(directory, "/webroot/.well-known/acme-challenge"));
    if fd < 0 {
        return false;
    }
    var root = silly_transport::Descriptor {
        fd: fd as i32,
    };
    defer silly_transport::close(root);
    var activation = SiteActivation {
    };
    if !managed_listener_match(prepared, count as i32, activation) {
        return false;
    }
    var app = AcmeChallengeApp {
        directory: fd as i32,
        hosts: config.hosts,
    };
    var identity = ServiceIdentity {
    };
    var gate = PrivilegeGate {
    };

    fn step(stage: PrivilegeStage) -> bool {
        match stage {
            Select => {
                return select_identity(path, prepared, identity);
            },
            Bind => {
                return activation.ready;
            },
            Runtime => {
                return acme_serve_challenge(app, activation, control, prepared.response_identity);
            },
            Release => {
                return true;
            },
            _ => {
                return apply_privilege_stage(path, prepared, identity, stage);
            },
        }
    }
    return privilege_gate(gate, false, step);
}

fn acme_serve_challenge(app: AcmeChallengeApp&, activation: SiteActivation&,
    control: silly_transport::Descriptor, response_identity: silly::ResponseIdentityOptions) -> bool {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.any("/*rest", 0);
    let plan = silly::prepare(router);
    if plan.issue.error != silly::RouteError.None {
        return false;
    }
    let options = silly::ServerOptions {
        response_identity: response_identity,
        connections_max: ACME_CHALLENGE_CONNECTIONS,
        limits: silly::Limits {
            head_bytes_max: 8192,
            header_bytes_max: 8192,
            body_bytes_max: 0,
            output_bytes_max: 8192,
            ..
        },
        idle_timeout_ms: 5000,
        head_timeout_ms: 5000,
        ..
    };
    fn transfer(state: silly::NoStream&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
        return silly::StreamStep.Done;
    }

    fn lifecycle(app: AcmeChallengeApp&, event: silly::Lifecycle<i64>) -> silly::HookResult {
        return silly::HookResult.Ok;
    }
    let result = silly::run_controlled_stream_server_set<i64, AcmeChallengeApp, silly::NoStream>(
        options, activation.listeners, control, true, plan, app,
        acme_challenge_handler, transfer, lifecycle);
    return result.ok;
}
