namespace cookie_filter_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn run_cookie_cmd(fields: silly::HeaderField[:], in_bytes: u8[:], op: silly::HeaderRewrite, names: u8[:],
    policy: silly::HeaderRewritePolicy = silly::HeaderRewritePolicy.UpstreamRequest) -> silly::ResponseError, u8[>..] {
        var work = silly::HeaderRewriteWork {
            limits: silly::Limits {
            },
            trailer_count: 0,
            ..
        };
        assert(silly::rewrite_stage_input(work, fields, in_bytes) == silly::ResponseError.None);
        let cmd = silly::HeaderRewriteCommand {
            operation: op,
            name_start: 0,
            name_bytes: names.len,
            value_start: 0,
            value_bytes: 0,
        };
        let sources = silly::HeaderRewriteSources {
            input: in_bytes,
            plan: names,
        };
        let err = silly::rewrite_run(work, sources, [cmd], policy);
        var out: u8[>..] = [];
        for index in work.live_count {
            let view = silly::rewrite_field_view(sources, work.scratch, work.fields[index]);
            out.append(view.name);
            out.push(':');
            out.append(view.value);
            out.push('\n');
        }
        return err, out;
    }

fn case_sensitive_and_multiline() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    let lim = silly::HeaderLimits {
    };
    assert(silly::append_header(fields, bytes, "Cookie", "session=a; Session=b;  \ttheme=dark ; ; ", lim)
        == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "cookie", "session=c", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "X-Trace", "123", lim) == silly::HeaderResult.Ok);

    let err1, out1 = run_cookie_cmd(fields, bytes, silly::HeaderRewrite.CookieUnset, "session");
    assert(err1 == silly::ResponseError.None);
    assert(out1 == "Cookie:Session=b; theme=dark\nX-Trace:123\n");

    let err2, out2 = run_cookie_cmd(fields, bytes, silly::HeaderRewrite.CookieUnsetUnless, "session");
    assert(err2 == silly::ResponseError.None);
    assert(out2 == "Cookie:session=a\ncookie:session=c\nX-Trace:123\n");
}

fn protected_cookie_names_and_malformed() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    let lim = silly::HeaderLimits {
    };
    assert(silly::append_header(fields, bytes, "Cookie", "Host=edge; Server=s1; broken; =empty; locale=en", lim)
        == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "X-Other", "ok", lim) == silly::HeaderResult.Ok);

    let err1, out1 = run_cookie_cmd(fields, bytes, silly::HeaderRewrite.CookieUnset, "Host,Server");
    assert(err1 == silly::ResponseError.None);
    assert(out1 == "Cookie:broken; =empty; locale=en\nX-Other:ok\n");

    let err2, out2 = run_cookie_cmd(fields, bytes, silly::HeaderRewrite.CookieUnsetUnless, "locale");
    assert(err2 == silly::ResponseError.None);
    assert(out2 == "Cookie:locale=en\nX-Other:ok\n");
}

fn response_policy_rejects_cookie_ops() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    let lim = silly::HeaderLimits {
    };
    assert(silly::append_header(fields, bytes, "Cookie", "session=a", lim) == silly::HeaderResult.Ok);

    let err1, _ = run_cookie_cmd(fields, bytes, silly::HeaderRewrite.CookieUnset, "session",
        silly::HeaderRewritePolicy.Response);
    assert(err1 == silly::ResponseError.InvalidHeader);

    let err2, _ = run_cookie_cmd(fields, bytes, silly::HeaderRewrite.CookieUnsetUnless, "session",
        silly::HeaderRewritePolicy.Response);
    assert(err2 == silly::ResponseError.InvalidHeader);
}

fn::main() {
    cookie_filter_test::case_sensitive_and_multiline();
    cookie_filter_test::protected_cookie_names_and_malformed();
    cookie_filter_test::response_policy_rejects_cookie_ops();
    print("cookie filter tests passed");
}
