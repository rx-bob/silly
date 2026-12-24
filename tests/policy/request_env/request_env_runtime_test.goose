import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn env_handler(ctx: silly::Context<i64, silly::NoStream> & , action: i64) {
    if action == 1 {
        let g = ctx.env("GLOBAL_ENV");
        let h = ctx.env("HOST_ENV");
        let p = ctx.env("PATH_ENV");
        assert(g.present);
        assert(g.value == "gval");
        assert(h.present);
        assert(h.value == "hval");
        assert(p.present);
        assert(p.value == "pval");
        assert(!ctx.env("MISSING").present);
        assert(!silly::informational_enabled(ctx));
        assert(silly::request_env_count(ctx.request_env()) == 3);
        ctx.respond_text(200, p.value);
        return;
    }
    if action == 10 {
        let stage = ctx.env("STAGE");
        assert(stage.present);
        assert(stage.value == "chain_env");
        ctx.decline();
        return;
    }
    if action == 11 {
        let stage = ctx.env("STAGE");
        assert(stage.present);
        assert(stage.value == "chain_env");
        ctx.respond_text(200, stage.value);
        return;
    }
    if action == 20 {
        let stage = ctx.env("STAGE");
        assert(stage.present);
        assert(stage.value == "sibling_env");
        ctx.respond_text(200, stage.value);
        return;
    }
    if action == 30 {
        assert(silly::request_env_empty(ctx.request_env()));
        assert(!ctx.env("GLOBAL_ENV").present);
        ctx.respond_text(200, "empty");
        return;
    }
    ctx.respond_empty(500);
}

fn dispatch_once(plan: silly::RoutePlan<i64>&, host: const u8[:], host_sel: i64,
    target: const u8[:]) -> i32, u8[>..] {
        var fields: silly::HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = silly::Response {
            limits: silly::Limits {
            },
            header_fields: fields,
            header_bytes: headers,
            output: output,
        };
        var app: i64 = 0;
        let req = silly::Request {
            host: host,
            host_selection: silly::HostSelection {
                status: silly::HostSelectStatus.MatchedBinding,
                scope: host_sel,
                ..
            },
            method: "GET",
            target: target,
            ..
        };
        var ctx = silly::Context<i64, silly::NoStream> {
            request: req,
            response: response,
            app: app,
        };
        silly::dispatch_route(plan, ctx, env_handler);
        return response.status, output;
    }

fn check_dispatch_and_prefix_fallthrough() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.setenv("GLOBAL_ENV", "gval");
    router.host("app.test") {
        h => {
            h.setenv("HOST_ENV", "hval");
            h.scope("/api") {
                p => {
                    p.setenv("PATH_ENV", "pval");
                    p.get("/info", 1);
                }
            };
            h.scope("/chain") {
                c => {
                    c.setenv("STAGE", "chain_env");
                    let chain_actions: i64[2] = [10, 11];
                    c.prefix("", chain_actions[..]);
                }
            };
            h.scope("/other") {
                o => {
                    o.setenv("STAGE", "sibling_env");
                    let other_actions: i64[1] = [20];
                    o.prefix("", other_actions[..]);
                }
            };
        }
    };

    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let s1, b1 = dispatch_once(plan, "app.test", 1, "/api/info");
    assert(s1 == 200);
    assert(b1[..] == "pval");

    let s2, b2 = dispatch_once(plan, "app.test", 1, "/chain/sub");
    assert(s2 == 200);
    assert(b2[..] == "chain_env");

    let s3, b3 = dispatch_once(plan, "app.test", 1, "/other/sub");
    assert(s3 == 200);
    assert(b3[..] == "sibling_env");

    var e_entries: silly::RouteEntry<i64>[>..] = [];
    var e_segments: silly::RouteSegment[>..] = [];
    var e_bytes: u8[>..] = [];
    var empty_router = silly::Router<i64> {
        entries: e_entries,
        segments: e_segments,
        bytes: e_bytes,
        ..
    };
    empty_router.get("/none", 30);
    let empty_plan = silly::prepare(empty_router);
    assert(empty_plan.issue.error == silly::RouteError.None);
    let s4, b4 = dispatch_once(empty_plan, "", 0, "/none");
    assert(s4 == 200);
    assert(b4[..] == "empty");
}

fn push_log_env(env: silly::AccessEnvVars&, name: const u8[:], value: const u8[:]) {
    let idx = env.count;
    let ns = env.used_bytes;
    for i in name.len {
        env.storage[ns + i] = name[i];
    }
    let vs = ns + name.len;
    for i in value.len {
        env.storage[vs + i] = value[i];
    }
    env.entries[idx] = silly::AccessEnvEntry {
        name_start: ns,
        name_bytes: name.len,
        val_start: vs,
        val_bytes: value.len,
    };
    env.used_bytes = vs + value.len;
    env.count = idx + 1;
}

fn check_access_log_env_rendering() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.setenv("APP_ENV", "prod");
    router.setenv("EMPTY_ENV", "");
    router.setenv("QUOTE_ENV", "a\"b");
    router.get("/ok", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let leaf = silly::header_rewrite_leaf(plan, 0, 0, "/ok");
    let view = silly::request_env_view(plan, leaf);

    let fmt_apache = "%{APP_ENV}e|%{EMPTY_ENV}e|%{MISSING}e";
    let compiled_apache = silly::access_log_compile(fmt_apache, silly::AccessLogEscape.Apache);
    assert(compiled_apache.valid);
    var buf: u8[256] = [0; 256];
    let n1 = silly::render_access_log_into(buf, fmt_apache, compiled_apache, silly::AccessLogData {
        request_env: view,
        ..
    });
    assert(n1 > 0);
    assert(buf[..n1] == "prod||-\n");

    let fmt_json = "{\"a\":\"%{APP_ENV}e\",\"e\":\"%{EMPTY_ENV}e\",\"m\":\"%{MISSING}e\",\"q\":\"%{QUOTE_ENV}e\"}";
    let compiled_json = silly::access_log_compile(fmt_json, silly::AccessLogEscape.JSON);
    assert(compiled_json.valid);
    let n2 = silly::render_access_log_into(buf, fmt_json, compiled_json, silly::AccessLogData {
        request_env: view,
        ..
    });
    assert(n2 > 0);
    assert(buf[..n2] == "{\"a\":\"prod\",\"e\":\"\",\"m\":null,\"q\":\"a\\\"b\"}\n");

    var telemetry = silly::AccessTelemetry {
    };
    push_log_env(telemetry.env, "APP_ENV", "override1");
    push_log_env(telemetry.env, "APP_ENV", "override2");
    let n3 = silly::render_access_log_into(buf, fmt_apache, compiled_apache, silly::AccessLogData {
        telemetry: telemetry,
        request_env: view,
        ..
    });
    assert(n3 > 0);
    assert(buf[..n3] == "override2||-\n");
}

fn main() {
    check_dispatch_and_prefix_fallthrough();
    check_access_log_env_rendering();
    print("request env runtime tests passed\n");
}
