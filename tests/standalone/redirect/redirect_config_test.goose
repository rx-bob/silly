import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;
import cli.configuration.types;

fn test_scalar_and_mapping_redirect() {
    var cfg = standalone::Config {
    };
    let yaml = "max-reprocesses: 8\nhosts:\n  \"example.com:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/old\":\n        redirect: https://new.example.com/\n      \"/perm\":\n        redirect:\n          status: 301\n          url: https://perm.example.com/\n      \"/int\":\n        redirect:\n          status: 307\n          internal: YES\n          url: /target\n";
    let res = standalone::parse_config("test.yaml", yaml, cfg);
    assert(res.ok);
    assert(cfg.max_reprocesses == 8);
    assert(cfg.redirect_actions == 3);
    assert(cfg.actions[0].kind == standalone::ActionKind.Redirect);
    assert(cfg.actions[0].redirect_status == 302);
    assert(!cfg.actions[0].redirect_internal);
    assert(cfg.actions[1].redirect_status == 301);
    assert(!cfg.actions[1].redirect_internal);
    assert(cfg.actions[2].redirect_status == 307);
    assert(cfg.actions[2].redirect_internal);
}

fn test_invalid_redirect_configs() {
    var cfg = standalone::Config {
    };
    let bad_status = "hosts:\n  \"example.com:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/bad\":\n        redirect:\n          status: 200\n          url: /ok\n";
    assert(!standalone::parse_config("test.yaml", bad_status, cfg).ok);

    let bad_url = "hosts:\n  \"example.com:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/bad\":\n        redirect: //evil.com/path\n";
    assert(!standalone::parse_config("test.yaml", bad_url, cfg).ok);

    let bad_reproc = "max-reprocesses: 65\nhosts:\n  \"example.com:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/ok\":\n        redirect: /dest\n";
    assert(!standalone::parse_config("test.yaml", bad_reproc, cfg).ok);

    let bad_scope = "redirect: /nope\nhosts:\n  \"example.com:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/ok\":\n        redirect: /dest\n";
    assert(!standalone::parse_config("test.yaml", bad_scope, cfg).ok);
}

fn main() {
    test_scalar_and_mapping_redirect();
    test_invalid_redirect_configs();
    print("standalone redirect config tests passed\n");
}
