namespace header_rewrite_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn field_vector(response: silly::Response&) -> u8[>..] {
    var vector: u8[>..] = [];
    for index in silly::response_head_count(response) {
        let field = silly::header_view(response.header_fields, response.header_bytes, index);
        for byte in field.name {
            vector.push(silly::header_lower(byte));
        }
        vector.push(':');
        vector.append(field.value);
        vector.push('\n');
    }
    return vector;
}

fn declarations(router: silly::Router<i64>&) {
    router.rewrite_header(silly::HeaderRewrite.Add, "Set-Cookie", "second");
    router.rewrite_header(silly::HeaderRewrite.Append, "Vary", " Origin ");
    router.rewrite_header(silly::HeaderRewrite.Merge, "VARY", "accept");
    router.rewrite_header(silly::HeaderRewrite.Merge, "VARY", "later");
    router.rewrite_header(silly::HeaderRewrite.SetIfEmpty, "X-Empty", "changed");
    router.rewrite_header(silly::HeaderRewrite.SetIfEmpty, "X-New", "new");
    router.rewrite_header(silly::HeaderRewrite.Set, "X-Replace", "replacement");
    router.remove_header("X-Toss");
    router.retain_headers(["Vary", "Set-Cookie", "X-Empty", "X-New", "X-Replace"]);
}

fn operations() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    declarations(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Vary", "Accept") == silly::ResponseError.None);
    assert(silly::add_header(response, "vary", "later") == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Replace", "old") == silly::ResponseError.None);
    assert(silly::add_header(response, "x-replace", "old2") == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Empty", "") == silly::ResponseError.None);
    assert(silly::add_header(response, "Set-Cookie", "first") == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Toss", "discard") == silly::ResponseError.None);
    assert(silly::add_header(response, "Server", "upstream") == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Other", "discard") == silly::ResponseError.None);
    assert(silly::declare_trailer(response, "X-Trailer") == silly::ResponseError.None);
    let program = silly::header_rewrite_program(plan, 0, silly::HeaderRewritePhase.Final);
    assert(silly::apply_header_rewrite(response, program) == silly::ResponseError.None);
    assert(field_vector(response) == "vary:Accept, Origin, later\nvary:later\nx-empty:\nset-cookie:first\nserver:upstream\nset-cookie:second\nx-new:new\nx-replace:replacement\n");
    assert(response.trailer_count == 1);
    assert(fields[fields.len - 1].value_bytes == -1);
    assert(silly::response_trailer_name(bytes, fields[fields.len - 1]) == "X-Trailer");
}

fn::main() {
    header_rewrite_test::operations();
    header_rewrite_test::scope_order();
    header_rewrite_test::atomic_limit();
    header_rewrite_test::declaration_limits();
    header_rewrite_test::prepared_limit();
    header_rewrite_test::shared_span_budget();
    header_rewrite_test::retain_empty();
    header_rewrite_test::host_scopes();
    header_rewrite_test::byte_line_limits();
    header_rewrite_test::upstream_policy();
    print("header rewrite field ordering passed");
}

fn check_program(program: silly::HeaderRewriteProgram, expected: u8[:]) {
    var values: u8[>..] = [];
    for command in program.commands {
        values.append(program.bytes[command.value_start..command.value_start + command.value_bytes]);
        values.push(',');
    }
    assert(values == expected);
}

fn scope_order() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var value: u8[3] = ['o', 'n', 'e'];
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", value);
    value[0] = 'x';
    router.scope("/api") {
        api =>
            api.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "api", silly::HeaderRewritePhase.All);
        api.scope("/v1") {
            v1 =>
                v1.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "v1");
            v1.get("/:id", 1);
        };
        api.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "late");
        api.get("/info", 2);
    };
    router.scope("/other") {
        other =>
            other.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "other", silly::HeaderRewritePhase.Early);
        other.get("/info", 3);
    };
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "root");
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let selected = silly::match_route(plan, "GET", "/api/v1/42");
    let leaf = silly::header_rewrite_leaf(plan, selected.scope, selected.route_id, "/api/v1/42");
    check_program(silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Final), "one,root,api,late,v1,");
    check_program(silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Early), "api,");
    let missing = silly::header_rewrite_leaf(plan, 0, -1, "/api/missing");
    check_program(silly::header_rewrite_program(plan, missing, silly::HeaderRewritePhase.Final), "one,root,api,late,");
    let sibling = silly::header_rewrite_leaf(plan, 0, -1, "/other/info");
    check_program(silly::header_rewrite_program(plan, sibling, silly::HeaderRewritePhase.Early), "other,");
    let outside = silly::header_rewrite_leaf(plan, 0, -1, "/apiculture");
    check_program(silly::header_rewrite_program(plan, outside, silly::HeaderRewritePhase.Final), "one,root,");
}

fn atomic_limit() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.rewrite_header(silly::HeaderRewrite.Set, "X-Base", "replaced");
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Extra", "over limit");
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
            header_count_max: 1,
            ..
        },
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Base", "original") == silly::ResponseError.None);
    let program = silly::header_rewrite_program(plan, 0, silly::HeaderRewritePhase.Final);
    assert(silly::apply_header_rewrite(response, program) == silly::ResponseError.HeaderCountLimit);
    assert(field_vector(response) == "x-base:original\n");
    assert(response.status == 200);
}

fn declaration_limits() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var protected = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    protected.rewrite_header(silly::HeaderRewrite.Set, "Content-Length", "123");
    assert(protected.issue.error == silly::RouteError.InvalidPolicy);
    assert(protected.rewrite_declarations.len == 0);
    assert(bytes.len == 0);

    var limited = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            header_rewrite_line_bytes_max: 9,
            ..
        },
        ..
    };
    limited.rewrite_header(silly::HeaderRewrite.Set, "X", "1234");
    assert(limited.issue.error == silly::RouteError.None);
    limited.rewrite_header(silly::HeaderRewrite.Set, "X", "12345");
    assert(limited.issue.error == silly::RouteError.StorageLimit);
    assert(limited.rewrite_declarations.len == 1);
}

fn prepared_limit() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            header_rewrite_commands_max: 1,
            ..
        },
        ..
    };
    router.rewrite_header(silly::HeaderRewrite.Add, "X", "one", silly::HeaderRewritePhase.All);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.PolicyLimit);
    assert(plan.rewrite_commands.len == 0);
    assert(plan.rewrite_selections.len == 0);
    let again = silly::prepare(router);
    assert(again.issue.error == silly::RouteError.PolicyLimit);
    assert(again.rewrite_commands.len == 0);
}

fn shared_span_budget() {
    for budget in 3..5 {
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var router = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            limits: silly::RouteLimits {
                header_rewrite_commands_max: budget,
                ..
            },
            ..
        };
        router.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "root", silly::HeaderRewritePhase.All);
        router.scope("/child") {
            child =>
                child.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "child");
            child.get("/info", 1);
        };
        router.scope("/sibling") {
            sibling =>
                sibling.get("/info", 2);
        };
        let plan = silly::prepare(router);
        if budget == 3 {
            assert(plan.issue.error == silly::RouteError.PolicyLimit);
            assert(plan.rewrite_commands.len == 0);
            assert(plan.rewrite_selections.len == 0);
        } else {
            assert(plan.issue.error == silly::RouteError.None);
            assert(plan.rewrite_commands.len == 4);
            let child = silly::header_rewrite_leaf(plan, 0, 0, "/child/info");
            let sibling = silly::header_rewrite_leaf(plan, 0, 1, "/sibling/info");
            check_program(silly::header_rewrite_program(plan, child, silly::HeaderRewritePhase.Final), "root,child,");
            check_program(silly::header_rewrite_program(plan, child, silly::HeaderRewritePhase.Early), "root,");
            check_program(silly::header_rewrite_program(plan, sibling, silly::HeaderRewritePhase.Final), "root,");
            assert(plan.rewrite_selections[child].early.start == plan.rewrite_selections[sibling].early.start);
        }
    }
}

fn retain_empty() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    const no_names: const u8[:][0] = [];
    router.retain_headers(no_names);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Drop", "drop") == silly::ResponseError.None);
    assert(silly::add_header(response, "Server", "upstream") == silly::ResponseError.None);
    assert(silly::add_header(response, "Date", "Wed, 21 Oct 2015 07:28:00 GMT") == silly::ResponseError.None);
    assert(silly::declare_trailer(response, "X-One") == silly::ResponseError.None);
    assert(silly::declare_trailer(response, "X-Two") == silly::ResponseError.None);
    assert(silly::add_trailer(response, "X-Two", "done") == silly::ResponseError.None);
    let program = silly::header_rewrite_program(plan, 0, silly::HeaderRewritePhase.Final);
    assert(silly::apply_header_rewrite(response, program) == silly::ResponseError.None);
    assert(field_vector(response) == "server:upstream\ndate:Wed, 21 Oct 2015 07:28:00 GMT\n");
    assert(response.trailer_count == 2);
    let heads = silly::response_head_count(response);
    assert(silly::response_trailer_names(fields[heads..], bytes) == "X-One, X-Two");
}

fn host_program(plan: silly::RoutePlan<i64>, authority: u8[:], method: u8[:], target: u8[:],
    expected: u8[:]) -> silly::RouteMatchResult {
        let selected = silly::match_host_route(plan, silly::HostContext {
            authority: authority
        }, method, target);
        let headers: silly::HeaderView[0] = [];
        let policy = silly::response_policy_for_match(plan, selected, method, target, headers);
        check_program(policy.rewrite_final, expected);
        return selected.result;
    }

fn host_scopes() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "root");
    router.host("api") {
        api =>
            api.alias("api.example.test");
        api.alias("alias.example.test");
        api.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "api");
        api.scope("/v1") {
            v1 =>
                v1.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "v1");
            v1.policy = silly::RoutePolicy {
                automatic_options: true,
                method_not_allowed: true,
                ..
            };
            v1.get("/info", 1);
        };
        api.scope("/assets") {
            assets =>
                assets.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "assets");
            assets.prefix("", [2]);
        };
    };
    router.host("web") {
        web =>
            web.alias("web.example.test");
        web.rewrite_header(silly::HeaderRewrite.Add, "X-Scope", "web");
        web.get("/v1/info", 3);
    };
    router.bind_default_host(0, "web");
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(host_program(plan, "alias.example.test", "GET", "/v1/info", "root,api,v1,")
        == silly::RouteMatchResult.Matched);
    assert(host_program(plan, "api.example.test", "POST", "/v1/info", "root,api,v1,")
        == silly::RouteMatchResult.MethodNotAllowed);
    assert(host_program(plan, "api.example.test", "OPTIONS", "/v1/info", "root,api,v1,")
        == silly::RouteMatchResult.GeneratedOptions);
    assert(host_program(plan, "api.example.test", "GET", "/v1/missing", "root,api,v1,")
        == silly::RouteMatchResult.NotFound);
    assert(host_program(plan, "api.example.test", "GET", "/assets/%66ile", "root,api,assets,")
        == silly::RouteMatchResult.Matched);
    assert(host_program(plan, "web.example.test", "GET", "/v1/info", "root,web,")
        == silly::RouteMatchResult.Matched);
    assert(host_program(plan, "unbound.example.test", "GET", "/v1/info", "root,web,")
        == silly::RouteMatchResult.Matched);
    let headers: silly::HeaderView[0] = [];
    let unavailable = silly::response_policy_for_match(plan,
        silly::RouteMatch {
            result: silly::RouteMatchResult.InvalidMethod,
            scope: 1,
            ..
        },
        "GET", "/v1/info", headers);
    check_program(unavailable.rewrite_final, "root,api,");
}

fn byte_line_limits() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.rewrite_header(silly::HeaderRewrite.Append, "X", "1234");
    let plan = silly::prepare(router);
    let program = silly::header_rewrite_program(plan, 0, silly::HeaderRewritePhase.Final);
    for index in 3 {
        var fields: silly::HeaderField[>..] = [];
        var bytes: u8[>..] = [];
        var output: u8[>..] = [];
        var response = silly::Response {
            limits: silly::Limits {
                header_bytes_max: if index == 1 {
                    7
                } else {
                    8
                },
                header_line_bytes_max: if index == 2 {
                    11
                } else {
                    12
                },
                ..
            },
            header_fields: fields,
            header_bytes: bytes,
            output: output,
            ..
        };
        assert(silly::begin_response(response, 200) == silly::ResponseError.None);
        assert(silly::add_header(response, "X", "a") == silly::ResponseError.None);
        let error = silly::apply_header_rewrite(response, program);
        if index == 0 {
            assert(error == silly::ResponseError.None);
            assert(field_vector(response) == "x:a, 1234\n");
        } else {
            assert(error == silly::ResponseError.HeaderBytesLimit);
            assert(field_vector(response) == "x:a\n");
        }
    }
}

fn upstream_policy() {
    let upstream = silly::HeaderRewritePolicy.UpstreamRequest;
    assert(!silly::header_rewrite_name_valid("Host", upstream));
    assert(!silly::header_rewrite_name_valid("Authorization", upstream));
    assert(!silly::header_rewrite_name_valid("HTTP2-Settings", upstream));
    assert(!silly::header_rewrite_name_valid("Proxy-Authorization", upstream));
    assert(silly::header_rewrite_name_valid("Server", upstream));
    assert(silly::header_rewrite_name_valid("Date", upstream));
    assert(!silly::header_rewrite_name_valid("Server", silly::HeaderRewritePolicy.Response));

    var in_fields: silly::HeaderField[>..] = [];
    var in_bytes: u8[>..] = [];
    let lim = silly::HeaderLimits {
    };
    assert(silly::append_header(in_fields, in_bytes, "Host", "api.example.com", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(in_fields, in_bytes, "Authorization", "Bearer tok", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(in_fields, in_bytes, "Server", "edge", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(in_fields, in_bytes, "X-Keep", "1", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(in_fields, in_bytes, "X-Drop", "2", lim) == silly::HeaderResult.Ok);
    var work = silly::HeaderRewriteWork {
        limits: silly::Limits {
        },
        trailer_count: 0,
        ..
    };
    assert(silly::rewrite_stage_input(work, in_fields, in_bytes) == silly::ResponseError.None);
    var plan_bytes: u8[>..] = "X-Keep";
    let cmd = silly::HeaderRewriteCommand {
        operation: silly::HeaderRewrite.UnsetUnless,
        name_start: 0,
        name_bytes: 6,
        value_start: 0,
        value_bytes: 0,
    };
    let sources = silly::HeaderRewriteSources {
        input: in_bytes,
        plan: plan_bytes,
    };
    assert(silly::rewrite_run(work, sources, [cmd], upstream) == silly::ResponseError.None);
    assert(work.live_count == 3);
    assert(silly::rewrite_field_view(sources, work.scratch, work.fields[0]).name == "Host");
    assert(silly::rewrite_field_view(sources, work.scratch, work.fields[1]).name == "Authorization");
    assert(silly::rewrite_field_view(sources, work.scratch, work.fields[2]).name == "X-Keep");
}
