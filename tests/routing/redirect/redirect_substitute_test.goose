import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn test_url_parsing() {
    let rel = silly::parse_redirect_url("/new/path?a=1");
    assert(rel.valid);
    assert(!rel.absolute);
    assert(rel.query_start > 0);
    assert(rel.query_bytes == 3);

    let abs = silly::parse_redirect_url("https://example.com:8443/v2");
    assert(abs.valid);
    assert(abs.absolute);
    assert(abs.is_https);
    assert(abs.port == 8443);

    let wc = silly::parse_redirect_url("https://*.new.example.com/");
    assert(wc.valid);
    assert(wc.host_kind == silly::RedirectHostKind.WildcardSubdomain);

    let full_wc = silly::parse_redirect_url("https://*/");
    assert(full_wc.valid);
    assert(full_wc.host_kind == silly::RedirectHostKind.WildcardFull);

    assert(!silly::parse_redirect_url("").valid);
    assert(!silly::parse_redirect_url("//evil.com/path").valid);
    assert(!silly::parse_redirect_url("ftp://example.com/").valid);
    assert(!silly::parse_redirect_url("/bad\r\nHeader: x").valid);
    assert(!silly::parse_redirect_url("/bad space").valid);
    assert(!silly::parse_redirect_url("/bad#frag").valid);
    assert(silly::valid_redirect_status(301));
    assert(silly::valid_redirect_status(302));
    assert(silly::valid_redirect_status(303));
    assert(silly::valid_redirect_status(307));
    assert(silly::valid_redirect_status(308));
    assert(!silly::valid_redirect_status(200));
    assert(!silly::valid_redirect_status(304));
}

fn setup_wc_routes(r: silly::Router<i64>&) {
    r.redirect("/old", "https://*.new.example.com/");
    r.redirect("/full", "https://*/");
    r.redirect("/pathwc", "https://example.com/*/");
    r.redirect("/hostonly", "https://target.example.com");
    r.redirect("/q", "https://target.example.com/dest?k=1");
}

fn check_sub(plan: silly::RoutePlan<i64>, sel: silly::HostSelection, dest: const u8[:],
    raw: const u8[:], suffix_start: i64, expected: const u8[:]) {
        var out: u8[1024] = [0; 1024];
        let n = silly::substitute_redirect_target(plan, silly::RedirectSubInput {
            dest_url: dest,
            parsed_dest: silly::parse_redirect_url(dest),
            raw_target: raw,
            raw_suffix_start: suffix_start,
            authority: "foo.example.com",
            host_selection: sel,
        }, out);
        assert(n > 0);
        assert(out[..n] == expected);
    }

fn test_substitution_and_method() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    silly::host(router, "wc", setup_wc_routes);
    router.bind_host("wc", "*.example.com");
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(silly::plan_redirects_enabled(plan));

    let sel = silly::host_select(plan, silly::HostContext {
        authority: "foo.example.com",
        port: 80,
    });
    assert(sel.status == silly::HostSelectStatus.MatchedBinding);
    check_sub(plan, sel, "https://*.new.example.com/", "/old/a/b?x=1", 4, "https://foo.new.example.com/a/b?x=1");
    check_sub(plan, sel, "https://*/", "/full/item", 5, "https://foo.example.com/item");
    check_sub(plan, sel, "https://example.com/*/", "/pathwc/z", 7, "https://example.com/foo/z");
    check_sub(plan, sel, "https://target.example.com", "/hostonly/bar", 9, "https://target.example.com/bar");
    check_sub(plan, sel, "https://target.example.com/dest?k=1", "/q/item?m=2", 2,
        "https://target.example.com/dest/item?k=1&m=2");
}

fn test_method_conversion() {
    assert(silly::redirect_effective_method(302, "POST") == "GET");
    assert(silly::redirect_effective_method(302, "HEAD") == "HEAD");
    assert(silly::redirect_effective_method(307, "POST") == "POST");
    assert(silly::redirect_effective_method(308, "DELETE") == "DELETE");
}

fn test_chain_and_cycles() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    router.max_reprocesses(3);
    router.internal_redirect("/a", "/b", 302);
    router.internal_redirect("/b", "/c", 307);
    router.get("/c/hello", 42);
    router.internal_redirect("/loop1", "/loop2", 302);
    router.internal_redirect("/loop2", "/loop1", 302);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(silly::plan_max_reprocesses(plan) == 3);

    var resolved = silly::RedirectResolved {
    };
    silly::resolve_redirect_chain(plan, silly::RedirectChainInput {
        method: "POST",
        target: "/a/hello?x=1",
        ..
    }, resolved);
    assert(resolved.status == silly::RedirectStatus.Internal);
    assert(resolved.hops == 2);
    assert(resolved.method_buf[..resolved.method_len] == "GET");
    assert(resolved.target_buf[..resolved.target_len] == "/c/hello?x=1");

    silly::resolve_redirect_chain(plan, silly::RedirectChainInput {
        method: "GET",
        target: "/loop1",
        ..
    }, resolved);
    assert(resolved.status == silly::RedirectStatus.LimitExceeded);
    assert(resolved.http_status == 502);
    assert(resolved.hops == 3);
    var hist: u8[512] = [0; 512];
    let hlen = silly::format_redirect_history(resolved.history, hist);
    assert(hlen > 0);
}

fn main() {
    test_url_parsing();
    test_substitution_and_method();
    test_method_conversion();
    test_chain_and_cycles();
    print("redirect substitute tests passed\n");
}
