namespace request_env_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import std;

import cli.config;
import cli.configuration.types;

const ACTIVE_FAULT: i64 = 0;

struct ValidateState {
    valid: bool = false,
    is_empty_val: bool = false,
    error_code: i64 = 0,
}

struct ScopeState {
    present: bool = false,
    val_code: i64 = 0,
    entry_count: i64 = 0,
    unique_keys: bool = true,
}

struct AccessLogState {
    rendered_code: i64 = 0,
    used_fallback_sentinel: bool = false,
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn validate_snapshot(s: ValidateState&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{\"valid\":",
        bstr(s.valid),
        ",\"is_empty_val\":",
        bstr(s.is_empty_val),
        ",\"error_code\":",
        s.error_code,
        "}}",
    );
}

fn scope_snapshot(s: ScopeState&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{\"present\":",
        bstr(s.present),
        ",\"val_code\":",
        s.val_code,
        ",\"entry_count\":",
        s.entry_count,
        ",\"unique_keys\":",
        bstr(s.unique_keys),
        "}}",
    );
}

fn access_log_snapshot(s: AccessLogState&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{\"rendered_code\":",
        s.rendered_code,
        ",\"used_fallback_sentinel\":",
        bstr(s.used_fallback_sentinel),
        "}}",
    );
}

fn run_validate(s: ValidateState&, case_id: i64) -> bool {
    if case_id < 0 || case_id > 7 {
        return false;
    }
    if case_id == 7 {
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var route_bytes: u8[>..] = [];
        var router = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: route_bytes,
            ..
        };
        for idx in 65 {
            var name: u8[>..] = [];
            name.append("V_");
            name.push('0' + ((idx / 10) as u8));
            name.push('0' + ((idx % 10) as u8));
            router.setenv(name[..], "x");
        }
        router.get("/over", 1);
        let plan = silly::prepare(router);
        s.valid = plan.issue.error == silly::RouteError.None;
        s.is_empty_val = false;
        s.error_code = if s.valid {
            0
        } else {
            3
        };
        return true;
    }
    var name_buf: u8[>..] = [];
    var val_buf: u8[>..] = [];
    if case_id == 0 {
        name_buf.append("APP_ENV");
        val_buf.append("prod");
    } else if case_id == 1 {
        name_buf.append("EMPTY_ENV");
    } else if case_id == 2 {
        name_buf.append("FOO=BAR");
        val_buf.append("v");
    } else if case_id == 3 {
        name_buf.append("1BAD");
        val_buf.append("v");
    } else if case_id == 4 {
        val_buf.append("v");
    } else if case_id == 5 {
        name_buf.append("GOOD");
        val_buf.append("a\nb");
    } else {
        for _ in 257 {
            name_buf.push('A');
        }
        val_buf.append("v");
    }
    var name_ok = silly::valid_request_env_name(name_buf[..]);
    if ACTIVE_FAULT == 1 && case_id == 2 {
        name_ok = true;
    }
    var val_ok = silly::valid_request_env_value(val_buf[..]);
    if ACTIVE_FAULT == 2 && case_id == 5 {
        val_ok = true;
    }
    if !name_ok {
        s.valid = false;
        s.is_empty_val = false;
        s.error_code = 1;
    } else if !val_ok {
        s.valid = false;
        s.is_empty_val = false;
        s.error_code = 2;
    } else {
        s.valid = true;
        s.is_empty_val = val_buf.len == 0;
        s.error_code = 0;
    }
    return true;
}

fn check_unique(view: silly::RequestEnvView) -> bool {
    let n = silly::request_env_count(view);
    for i in n {
        let a = silly::request_env_at(view, i);
        for j in(i + 1)..n {
            let b = silly::request_env_at(view, j);
            if silly::request_env_bytes_equal(a.name, b.name) {
                return false;
            }
        }
    }
    return true;
}

fn prefix_handler(ctx: silly::Context<i64, silly::NoStream> & , action: i64) {
    if action == 10 {
        ctx.decline();
        return;
    }
    let stage = ctx.env("STAGE");
    if ACTIVE_FAULT == 7 || !stage.present {
        ctx.respond_text(200, "");
        return;
    }
    ctx.respond_text(200, stage.value);
}

fn encode_val(v: const u8[:]) -> i64 {
    if v == "g1" {
        return 1;
    }
    if v == "h2" {
        return 2;
    }
    if v == "r3" {
        return 3;
    }
    if v == "s4" {
        return 4;
    }
    if v == "" {
        return 5;
    }
    if v == "p6" {
        return 6;
    }
    return 0;
}

fn run_scope(s: ScopeState&, target_id: i64) -> bool {
    if target_id < 0 || target_id > 8 {
        return false;
    }
    if target_id == 5 {
        var cfg = standalone::Config {
        };
        let yaml = "listen: 8080\nhosts:\n  localhost:\n    paths:\n      /:\n        file.dir: public\n        setenv:\n          SAME: s4\n        unsetenv: SAME\n";
        let res = standalone::parse_config("site.conf", yaml, cfg);
        assert(res.ok);
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var route_bytes: u8[>..] = [];
        var router = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: route_bytes,
            ..
        };
        let p = cfg.paths[0];
        if ACTIVE_FAULT == 5 {
            router.setenv("SAME", "s4");
            router.unsetenv("SAME");
        } else {
            for i in p.env_count {
                let rule = cfg.env_rules[p.env_start + i];
                let name = cfg.env_bytes[rule.name_start..rule.name_start + rule.name_bytes];
                if rule.unset {
                    router.unsetenv(name);
                } else {
                    let val = cfg.env_bytes[rule.value_start..rule.value_start + rule.value_bytes];
                    router.setenv(name, val);
                }
            }
        }
        router.get("/", 1);
        let plan = silly::prepare(router);
        assert(plan.issue.error == silly::RouteError.None);
        let leaf = silly::header_rewrite_leaf(plan, 0, 0, "/");
        let view = silly::request_env_view(plan, leaf);
        let got = silly::request_env_get(view, "SAME");
        s.present = got.present;
        s.val_code = if got.present {
            encode_val(got.value)
        } else {
            0
        };
        s.entry_count = silly::request_env_count(view);
        s.unique_keys = check_unique(view);
        return true;
    }
    if target_id == 8 {
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var route_bytes: u8[>..] = [];
        var router = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: route_bytes,
            ..
        };
        router.scope("/chain") {
            c => {
                c.setenv("STAGE", "p6");
                let acts: i64[2] = [10, 11];
                c.prefix("", acts[..]);
            }
        };
        let plan = silly::prepare(router);
        assert(plan.issue.error == silly::RouteError.None);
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
            method: "GET",
            target: "/chain/x",
            ..
        };
        var ctx = silly::Context<i64, silly::NoStream> {
            request: req,
            response: response,
            app: app,
        };
        silly::dispatch_route(plan, ctx, prefix_handler);
        s.present = output.len > 0;
        s.val_code = if s.present {
            encode_val(output[..])
        } else {
            0
        };
        s.entry_count = 1;
        s.unique_keys = true;
        return true;
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.setenv("GLOBAL_K", "g1");
    router.setenv("CaseKey", "g1");
    router.setenv("EMPTY", "");
    router.get("/g", 1);
    router.host("h.test") {
        h => {
            h.setenv("SHARED", "h2");
            h.get("/h", 2);
            h.scope("/u") {
                u => {
                    u.unsetenv("SHARED");
                    u.get("/p", 3);
                    u.scope("/r") {
                        r => {
                            r.setenv("SHARED", "r3");
                            r.get("/p", 4);
                        }
                    };
                }
            };
            h.scope("/s") {
                sb => {
                    sb.get("/p", 5);
                }
            };
        }
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var leaf: i64 = 0;
    var key: const u8[:] = "GLOBAL_K";
    if target_id == 0 {
        leaf = silly::header_rewrite_leaf(plan, 0, 0, "/g");
        key = "GLOBAL_K";
    } else if target_id == 1 {
        leaf = silly::header_rewrite_leaf(plan, 1, 1, "/h");
        key = "SHARED";
    } else if target_id == 2 {
        leaf = silly::header_rewrite_leaf(plan, 1, 2, "/u/p");
        key = "SHARED";
    } else if target_id == 3 {
        leaf = silly::header_rewrite_leaf(plan, 1, 4, "/s/p");
        key = "SHARED";
    } else if target_id == 4 {
        leaf = silly::header_rewrite_leaf(plan, 1, 3, "/u/r/p");
        key = "SHARED";
    } else if target_id == 6 {
        leaf = silly::header_rewrite_leaf(plan, 0, 0, "/g");
        key = "casekey";
    } else {
        leaf = silly::header_rewrite_leaf(plan, 0, 0, "/g");
        key = "EMPTY";
    }
    let view = silly::request_env_view(plan, leaf);
    var got = silly::request_env_get(view, key);
    if ACTIVE_FAULT == 3 && target_id == 6 {
        got = silly::request_env_get(view, "CaseKey");
    }
    if ACTIVE_FAULT == 4 && target_id == 3 {
        got = silly::FieldValue {
        };
    }
    if ACTIVE_FAULT == 6 && target_id == 7 {
        got = silly::FieldValue {
        };
    }
    s.present = got.present;
    s.val_code = if got.present {
        encode_val(got.value)
    } else {
        0
    };
    s.entry_count = silly::request_env_count(view);
    s.unique_keys = check_unique(view);
    return true;
}

fn push_env(env: silly::AccessEnvVars&, name: const u8[:], value: const u8[:]) {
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

fn render_env_case(view: silly::RequestEnvView, fmt: const u8[:], escape: silly::AccessLogEscape,
    tel: const silly::AccessTelemetry?, expected: const u8[:], code: i64) -> i64, bool {
        let comp = silly::access_log_compile(fmt, escape);
        var buf: u8[128] = [0; 128];
        let n = silly::render_access_log_into(buf, fmt, comp, silly::AccessLogData {
            telemetry: tel,
            request_env: view,
            ..
        });
        assert(n > 0);
        let sentinel: const u8[:] = if escape == silly::AccessLogEscape.JSON {
            "null\n"
        } else {
            "-\n"
        };
        let used_sentinel = buf[..n] == sentinel;
        let out_code = if buf[..n] == expected {
            code
        } else {
            0
        };
        return out_code, used_sentinel;
    }

fn run_access_log(s: AccessLogState&, case_id: i64) -> bool {
    if case_id < 0 || case_id > 5 {
        return false;
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.setenv("APP", "prod");
    router.setenv("EMPTY", "");
    router.setenv("QUOTED", "a\"b");
    router.get("/ok", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let leaf = silly::header_rewrite_leaf(plan, 0, 0, "/ok");
    let view = silly::request_env_view(plan, leaf);

    if case_id == 0 {
        s.rendered_code, s.used_fallback_sentinel = render_env_case(view, "%{MISSING}e",
            silly::AccessLogEscape.Apache, null, "-\n", 1);
    } else if case_id == 1 {
        s.rendered_code, s.used_fallback_sentinel = render_env_case(view, "\"%{MISSING}e\"",
            silly::AccessLogEscape.JSON, null, "null\n", 2);
    } else if case_id == 2 {
        s.rendered_code, s.used_fallback_sentinel = render_env_case(view, "%{APP}e",
            silly::AccessLogEscape.Apache, null, "prod\n", 3);
    } else if case_id == 3 {
        var tel = silly::AccessTelemetry {
        };
        if ACTIVE_FAULT != 8 {
            push_env(tel.env, "APP", "rt1");
            push_env(tel.env, "APP", "rt2");
        }
        s.rendered_code, s.used_fallback_sentinel = render_env_case(view, "%{APP}e",
            silly::AccessLogEscape.Apache, tel, "rt2\n", 4);
    } else if case_id == 4 {
        s.rendered_code, s.used_fallback_sentinel = render_env_case(view, "%{EMPTY}e",
            silly::AccessLogEscape.Apache, null, "\n", 5);
    } else {
        s.rendered_code, s.used_fallback_sentinel = render_env_case(view, "\"%{QUOTED}e\"",
            silly::AccessLogEscape.JSON, null, "\"a\\\"b\"\n", 6);
    }
    return true;
}
