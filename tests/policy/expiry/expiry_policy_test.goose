namespace expiry_policy_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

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

fn check_valid_spec(spec: u8[:], expected_seconds: i64, expected_header: u8[:]) {
    let policy, ok = silly::parse_expiry_spec(spec);
    assert(ok);
    assert(policy.enabled);
    assert(policy.max_age_seconds == expected_seconds);
    assert(policy.header_value[..] == expected_header);
    assert(silly::valid_expiry_policy(policy));
}

fn check_parse_and_format() {
    let p_off, ok_off = silly::parse_expiry_spec("OFF");
    assert(ok_off);
    assert(!p_off.enabled);
    assert(p_off.max_age_seconds == 0);
    assert(p_off.header_value.len == 0);
    assert(silly::valid_expiry_policy(p_off));

    let p_off2, ok_off2 = silly::parse_expiry_spec("  off\t");
    assert(ok_off2);
    assert(!p_off2.enabled);

    let p_off3, ok_off3 = silly::parse_expiry_spec("Off");
    assert(ok_off3);
    assert(!p_off3.enabled);

    check_valid_spec("0 seconds", 0, "max-age=0");
    check_valid_spec("1 second", 1, "max-age=1");
    check_valid_spec("2 MINUTES", 120, "max-age=120");
    check_valid_spec("3\tHour", 10800, "max-age=10800");
    check_valid_spec("1 day", 86400, "max-age=86400");
    check_valid_spec("1 month", 2592000, "max-age=2592000");
    check_valid_spec("1 year", 31536000, "max-age=31536000");
    check_valid_spec("9223372036854775807 seconds", 9223372036854775807, "max-age=9223372036854775807");

    let bad_specs: const u8[:][14] = [
        "",
        "   ",
        "-1 day",
        "+1 day",
        "60",
        "1 week",
        "1 secondfoo",
        "1 day extra",
        "9223372036854775808 seconds",
        "9223372036854775807 days",
        "1day",
        "off now",
        "1 day\n",
        "1 day\r",
    ];
    for spec in bad_specs {
        let _, ok = silly::parse_expiry_spec(spec);
        assert(!ok);
    }

    var nul_spec: u8[6] = ['1', ' ', 'd', 'a', 'y', 0];
    let _, ok_nul = silly::parse_expiry_spec(nul_spec[..]);
    assert(!ok_nul);
}

fn check_status_eligibility() {
    let eligible: i32[9] = [200, 201, 204, 206, 301, 302, 303, 304, 307];
    for status in eligible {
        assert(silly::expiry_status_eligible(status));
    }
    let ineligible: i32[17] = [
        100,
        103,
        202,
        203,
        205,
        300,
        308,
        400,
        403,
        404,
        405,
        410,
        416,
        421,
        500,
        502,
        503,
    ];
    for status in ineligible {
        assert(!silly::expiry_status_eligible(status));
    }
}

fn reset_test_response(response: silly::Response&) {
    response.phase = silly::ResponsePhase.Empty;
    response.header_fields.clear();
    response.header_bytes.clear();
    response.output.clear();
    response.trailer_count = 0;
}

fn check_cache_control_merge() {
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
    assert(silly::apply_expiry_value(response, "max-age=60") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:max-age=60\n");
    assert(silly::apply_expiry_value(response, "max-age=60") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:max-age=60\n");

    reset_test_response(response);
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "public") == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=3600") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:public, max-age=3600\n");

    reset_test_response(response);
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "no-transform") == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=3600") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:no-transform, max-age=3600\n");
    assert(silly::response_has_no_transform(response));

    reset_test_response(response);
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "") == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=120") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:max-age=120\n");

    reset_test_response(response);
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "public, MAX-AGE=60") == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=60") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:public, MAX-AGE=60\n");

    reset_test_response(response);
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "public") == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "must-revalidate") == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=60") == silly::ResponseError.None);
    assert(field_vector(response) == "cache-control:public\ncache-control:must-revalidate, max-age=60\n");

    reset_test_response(response);
    assert(silly::begin_response(response, 404) == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=60") == silly::ResponseError.None);
    assert(field_vector(response) == "");
}

fn check_atomic_limits() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var limits = silly::Limits {
        header_line_bytes_max: 24,
        ..
    };
    var response = silly::Response {
        limits: limits,
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "Cache-Control", "pub") == silly::ResponseError.None);
    assert(silly::apply_expiry_value(response, "max-age=60") == silly::ResponseError.HeaderBytesLimit);
    assert(field_vector(response) == "cache-control:pub\n");
}

fn check_scope_inheritance() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.expires_spec("1 day");
    router.get("/", 1);
    router.scope("/static") {
        st => {
            st.expires_seconds(7200);
            st.get("/app.js", 2);
            st.scope("/immutable") {
                im => {
                    im.get("/bundle.js", 3);
                }
            }
        }
    }
    router.scope("/events") {
        ev => {
            ev.expires_off();
            ev.get("/stream", 4);
        }
    }
    router.scope("/sibling") {
        sb => {
            sb.get("/item", 5);
        }
    }
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let leaf_root = silly::header_rewrite_leaf(plan, 0, -1, "/");
    let prog_root = silly::header_rewrite_program(plan, leaf_root, silly::HeaderRewritePhase.Final);
    assert(prog_root.commands.len == 1);
    assert(prog_root.commands[0].operation == silly::HeaderRewrite.Expires);
    assert(silly::header_rewrite_program(plan, leaf_root, silly::HeaderRewritePhase.Early).commands.len == 0);

    let leaf_static = silly::header_rewrite_leaf(plan, 0, -1, "/static/app.js");
    let prog_static = silly::header_rewrite_program(plan, leaf_static, silly::HeaderRewritePhase.Final);
    assert(prog_static.commands.len == 1);
    let c_st = prog_static.commands[0];
    assert(plan.bytes[c_st.value_start..c_st.value_start + c_st.value_bytes] == "max-age=7200");

    let leaf_imm = silly::header_rewrite_leaf(plan, 0, -1, "/static/immutable/bundle.js");
    let prog_imm = silly::header_rewrite_program(plan, leaf_imm, silly::HeaderRewritePhase.Final);
    assert(prog_imm.commands.len == 1);
    let c_im = prog_imm.commands[0];
    assert(plan.bytes[c_im.value_start..c_im.value_start + c_im.value_bytes] == "max-age=7200");

    let leaf_ev = silly::header_rewrite_leaf(plan, 0, -1, "/events/stream");
    let prog_ev = silly::header_rewrite_program(plan, leaf_ev, silly::HeaderRewritePhase.Final);
    assert(prog_ev.commands.len == 0);

    let leaf_sb = silly::header_rewrite_leaf(plan, 0, -1, "/sibling/item");
    let prog_sb = silly::header_rewrite_program(plan, leaf_sb, silly::HeaderRewritePhase.Final);
    assert(prog_sb.commands.len == 1);
    let c_sb = prog_sb.commands[0];
    assert(plan.bytes[c_sb.value_start..c_sb.value_start + c_sb.value_bytes] == "max-age=86400");
}

fn::main() {
    expiry_policy_test::check_parse_and_format();
    expiry_policy_test::check_status_eligibility();
    expiry_policy_test::check_cache_control_merge();
    expiry_policy_test::check_atomic_limits();
    expiry_policy_test::check_scope_inheritance();
    print("expiry policy tests passed");
}
