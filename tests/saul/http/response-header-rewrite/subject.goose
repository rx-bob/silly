namespace response_header_rewrite_subject;

import silly from "../../../..";

import std;

fn declare(router: silly::Router<i64>&, op: i64) {
    if op == 5 {
        router.remove_header("x-a");
    } else if op == 6 {
        router.retain_headers(["x-a"]);
    } else {
        let operations = [silly::HeaderRewrite.Add, silly::HeaderRewrite.Append, silly::HeaderRewrite.Merge,
            silly::HeaderRewrite.Set, silly::HeaderRewrite.SetIfEmpty];
        router.rewrite_header(operations[op], "x-a", "beta");
    }
}

fn add_inputs(response: silly::Response&, profile: i64) {
    if profile != 0 {
        let value = if profile == 1 {
            ""
        } else if profile == 2 {
            "alpha"
        } else {
            "beta"
        };
        assert(silly::add_header(response, "X-A", value) == silly::ResponseError.None);
    }
    assert(silly::add_header(response, "X-B", "other") == silly::ResponseError.None);
    if profile == 2 {
        assert(silly::add_header(response, "x-a", "beta") == silly::ResponseError.None);
    }
    assert(silly::add_header(response, "Server", "upstream") == silly::ResponseError.None);
}

fn digit(field: silly::HeaderView) -> i64 {
    if silly::header_name_equal(field.name, "x-b") {
        assert(field.value == "other");
        return 1;
    }
    if silly::header_name_equal(field.name, "server") {
        assert(field.value == "upstream");
        return 2;
    }
    assert(silly::header_name_equal(field.name, "x-a"));
    let values = ["", "alpha", "beta", "alpha, beta", "beta, beta"];
    for index in values.len {
        if field.value == values[index] {
            return index + 3;
        }
    }
    assert(false);
    return 0;
}

fn projected(response: silly::Response&) -> i64 {
    var vector: i64 = 0;
    assert(silly::response_head_count(response) <= 5);
    for index in silly::response_head_count(response) {
        vector = vector * 10 + digit(silly::header_view(response.header_fields, response.header_bytes, index));
    }
    return vector;
}

fn case(output: u8[>..]&, op: i64, profile: i64, capacity: i64) {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    declare(router, op);
    router.get("/info", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let headers: silly::HeaderView[0] = [];
    let policy = silly::response_policy(plan, "GET", "/info", headers);
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var body: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
            header_count_max: capacity,
            ..
        },
        header_fields: fields,
        header_bytes: bytes,
        output: body,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    add_inputs(response, profile);
    let error = silly::apply_header_rewrite(response, policy.rewrite_final);
    let published = error == silly::ResponseError.None;
    let vector = projected(response);
    let label = if op == 0 && profile == 2 && capacity == 5 {
        "add-order"
    } else if op == 4 && profile == 1 && capacity == 5 {
        "empty-present"
    } else if op == 6 && profile == 0 && capacity == 5 {
        "protected-retain"
    } else {
        "matrix"
    };
    format(output, label, "\t{\"name\":\"apply_rule\",\"args\":[", op, ",", profile, ",", capacity,
        "]}\t{\"status\":\"accepted\",\"state\":{\"vector\":", vector, ",\"published\":", published, "}}\n");
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    output.append("init\t[]\t{\"status\":\"accepted\",\"state\":{\"vector\":0,\"published\":false}}\n");
    let counts = [2, 3, 4, 3];
    for op in 7 {
        for profile in counts.len {
            case(output, op, profile, counts[profile]);
            case(output, op, profile, 5);
        }
    }
    for sequence in 5 {
        sequence_case(output, sequence, 4);
        sequence_case(output, sequence, 5);
    }
    return output;
}

fn scope_trace() -> u8[>..] {
    var output: u8[>..] = [];
    output.append("init\t[]\t{\"status\":\"accepted\",\"state\":{\"vector\":0}}\n");
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Order", "1");
    router.get("/", 0);
    router.scope("/api") {
        api =>
        api.rewrite_header(silly::HeaderRewrite.Add, "X-Order", "3", silly::HeaderRewritePhase.All);
        api.rewrite_header(silly::HeaderRewrite.Add, "X-Order", "4");
        api.get("/info", 1);
    };
    router.scope("/other") {
        other =>
        other.rewrite_header(silly::HeaderRewrite.Add, "X-Order", "5", silly::HeaderRewritePhase.Early);
        other.get("/info", 2);
    };
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Order", "2", silly::HeaderRewritePhase.All);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let paths = ["/", "/api/info", "/other/info"];
    for leaf in paths.len {
        let headers: silly::HeaderView[0] = [];
        let policy = silly::response_policy(plan, "GET", paths[leaf], headers);
        for early in[false, true] {
            let program = if early {
                policy.rewrite_early
            } else {
                policy.rewrite_final
            };
            var vector: i64 = 0;
            for command in program.commands {
                let value = program.bytes[command.value_start..command.value_start + command.value_bytes];
                assert(value.len == 1);
                assert(value[0] >= '1');
                assert(value[0] <= '5');
                vector = vector * 10 + (value[0] - '0');
            }
            format(output, "scope\t{\"name\":\"select_program\",\"args\":[", leaf, ",", early,
                "]}\t{\"status\":\"accepted\",\"state\":{\"vector\":", vector, "}}\n");
        }
    }
    return output;
}

fn sequence_declarations(router: silly::Router<i64>&, sequence: i64) {
    let first = [3, 0, 2, 5, 6];
    let second = [0, 3, 2, 4, 5];
    declare(router, first[sequence]);
    declare(router, second[sequence]);
}

fn sequence_case(output: u8[>..]&, sequence: i64, capacity: i64) {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    sequence_declarations(router, sequence);
    router.get("/info", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let headers: silly::HeaderView[0] = [];
    let policy = silly::response_policy(plan, "GET", "/info", headers);
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var body: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
            header_count_max: capacity,
            ..
        },
        header_fields: fields,
        header_bytes: bytes,
        output: body,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    add_inputs(response, 2);
    let error = silly::apply_header_rewrite(response, policy.rewrite_final);
    let published = error == silly::ResponseError.None;
    let vector = projected(response);
    format(output, "sequence\t{\"name\":\"apply_sequence\",\"args\":[", sequence, ",", capacity,
        "]}\t{\"status\":\"accepted\",\"state\":{\"vector\":", vector, ",\"published\":", published, "}}\n");
}
