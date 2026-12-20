namespace standalone_proxy_header_rewrite_test;

import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import cli.backends.resources;
import cli.config;
import cli.configuration.header_rewrites;
import cli.configuration.types;
import cli.prepare;

fn check_proxy_header_directives_and_layering() {
    let input = str(
        "proxy.header.set: 'X-Global: 1'\n",
        "proxy.header.setifempty: 'X-Trace: gen'\n",
        "listen: 8080\n",
        "hosts:\n",
        "  one.test:\n",
        "    proxy.header.add: 'X-Host: one'\n",
        "    proxy.header.merge: 'Vary: Accept-Language'\n",
        "    paths:\n",
        "      /v1:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001'\n",
        "        proxy.header.append: 'Via: edge'\n",
        "        proxy.header.unset: X-Debug\n",
        "        proxy.header.unsetunless:\n",
        "          - X-Global\n",
        "          - Cookie\n",
        "        proxy.header.cookie.unset:\n",
        "          - session_id\n",
        "          - Host\n",
        "        proxy.header.cookie.unsetunless: locale\n",
        "      /plain:\n",
        "        file.dir: public\n");
    var config = standalone::Config {
    };
    let result = standalone::parse_config("site.conf", input, config);
    assert(result.ok);
    assert(config.global_proxy_header_count == 2);
    assert(config.hosts[0].proxy_header_count == 2);
    assert(config.paths[0].proxy_header_count == 6);
    assert(config.paths[1].proxy_header_count == 0);

    var prepared = standalone::PreparedSite {
    };
    standalone::prepare_proxy_routes(prepared, config);
    assert(prepared.site_actions.len == 2);
    let proxy_rules = prepared.site_actions[0].header_rules;
    assert(proxy_rules.commands.len == 10);
    assert(proxy_rules.commands[0].operation == silly::HeaderRewrite.Set);
    assert(proxy_rules.commands[2].operation == silly::HeaderRewrite.Add);
    assert(proxy_rules.commands[4].operation == silly::HeaderRewrite.Append);
    assert(proxy_rules.commands[7].operation == silly::HeaderRewrite.CookieUnset);
    let cookie1 = proxy_rules.bytes[proxy_rules.commands[7].name_start..
        proxy_rules.commands[7].name_start + proxy_rules.commands[7].name_bytes];
    assert(cookie1 == "session_id");
    assert(proxy_rules.commands[8].operation == silly::HeaderRewrite.CookieUnset);
    let cookie2 = proxy_rules.bytes[proxy_rules.commands[8].name_start..
        proxy_rules.commands[8].name_start + proxy_rules.commands[8].name_bytes];
    assert(cookie2 == "Host");
    assert(proxy_rules.commands[9].operation == silly::HeaderRewrite.CookieUnsetUnless);
    assert(prepared.site_actions[1].header_rules.commands.len == 0);
}

fn check_proxy_header_rejections() {
    let bad_when = str(
        "listen: 8080\n",
        "hosts:\n  one.test:\n    paths:\n      /v1:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001'\n",
        "        proxy.header.set:\n          header: 'X-Test: 1'\n          when: early\n");
    var c1 = standalone::Config {
    };
    assert(!standalone::parse_config("bad_when.conf", bad_when, c1).ok);

    let bad_host = str(
        "listen: 8080\n",
        "hosts:\n  one.test:\n    paths:\n      /v1:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001'\n",
        "        proxy.header.set: 'Host: evil.example'\n");
    var c2 = standalone::Config {
    };
    assert(!standalone::parse_config("bad_host.conf", bad_host, c2).ok);

    let bad_auth = str(
        "listen: 8080\n",
        "hosts:\n  one.test:\n    paths:\n      /v1:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001'\n",
        "        proxy.header.unset: Authorization\n");
    var c3 = standalone::Config {
    };
    assert(!standalone::parse_config("bad_auth.conf", bad_auth, c3).ok);

    let bad_cookie = str(
        "listen: 8080\n",
        "hosts:\n  one.test:\n    paths:\n      /v1:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001'\n",
        "        proxy.header.cookie.unset: 'bad cookie'\n");
    var c4 = standalone::Config {
    };
    assert(!standalone::parse_config("bad_cookie.conf", bad_cookie, c4).ok);

    let bad_ext = str(
        "listen: 8080\n",
        "hosts:\n  one.test:\n    paths:\n      /v1:\n        file.dir: public\n",
        "file.custom-handler:\n  extension: .txt\n  proxy.header.set: 'X-Ext: 1'\n");
    var c5 = standalone::Config {
    };
    assert(!standalone::parse_config("bad_ext.conf", bad_ext, c5).ok);
}

fn check_proxy_preserve_host_scoping() {
    let input = str(
        "listen: 8080\n",
        "proxy.preserve-host: ON\n",
        "hosts:\n",
        "  one.test:\n",
        "    proxy.preserve-host: OFF\n",
        "    paths:\n",
        "      /inherited-off:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001/v1'\n",
        "      /override-on:\n",
        "        proxy.preserve-host: ON\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001/v1'\n",
        "  two.test:\n",
        "    paths:\n",
        "      /global-on:\n",
        "        proxy.reverse.url: 'http://127.0.0.1:9001/v1'\n");
    var config = standalone::Config {
    };
    let result = standalone::parse_config("preserve_host.conf", input, config);
    assert(result.ok);
    assert(config.actions.len == 3);
    assert(!config.actions[0].preserve_host);
    assert(config.actions[1].preserve_host);
    assert(config.actions[2].preserve_host);

    var prepared = standalone::PreparedSite {
    };
    standalone::prepare_proxy_routes(prepared, config);
    assert(prepared.site_actions.len == 3);
    assert(!prepared.site_actions[0].preserve_host);
    assert(prepared.site_actions[1].preserve_host);
    assert(prepared.site_actions[2].preserve_host);

    let bad_val = str(
        "listen: 8080\n",
        "proxy.preserve-host: MAYBE\n",
        "hosts:\n  one.test:\n    paths:\n      /:\n        file.dir: public\n");
    var bad_cfg = standalone::Config {
    };
    assert(!standalone::parse_config("bad_ph.conf", bad_val, bad_cfg).ok);
}

fn::main() {
    standalone_proxy_header_rewrite_test::check_proxy_header_directives_and_layering();
    standalone_proxy_header_rewrite_test::check_proxy_header_rejections();
    standalone_proxy_header_rewrite_test::check_proxy_preserve_host_scoping();
    print("standalone proxy header rewrite config tests passed");
}
