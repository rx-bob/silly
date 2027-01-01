import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;
import cli.configuration.types;
import cli.directives;

fn check_connect_compilation_and_inheritance() {
    var cfg = standalone::Config {
    };
    let doc = str(
        "{\"listen\":8080,",
        "\"proxy.happy-eyeballs.connection-attempt-delay\":120,",
        "\"proxy.happy-eyeballs.name-resolution-delay\":30,",
        "\"hosts\":{\"localhost\":{",
        "\"proxy.happy-eyeballs.connection-attempt-delay\":200,",
        "\"paths\":{\"/\":{\"proxy.connect\":[\"+*:443\",\"-127.0.0.1:443\"]}}}}}"
    );
    let parsed = standalone::parse_config("/site/silly.conf", doc, cfg);
    assert(parsed.ok);
    assert(cfg.connect_actions == 1);
    assert(cfg.proxy_actions == 0);
    assert(cfg.connect_rules.len == 2);
    assert(cfg.actions.len == 1);
    assert(cfg.actions[0].kind == standalone::ActionKind.Connect);
    assert(cfg.actions[0].connect_attempt_delay_ms == 200);
    assert(cfg.actions[0].connect_name_resolution_delay_ms == 30);
    assert(cfg.actions[0].connect_rule_start == 0);
    assert(cfg.actions[0].connect_rule_count == 2);
}

fn check_connect_rejections() {
    var bad_path_cfg = standalone::Config {
    };
    let bad_path = str(
        "{\"listen\":8080,\"hosts\":{\"localhost\":{",
        "\"paths\":{\"/api\":{\"proxy.connect\":[\"+*:443\"]}}}}}"
    );
    let bad_path_res = standalone::parse_config("/site/silly.conf", bad_path, bad_path_cfg);
    assert(!bad_path_res.ok);

    var bad_acl_cfg = standalone::Config {
    };
    let bad_acl = str(
        "{\"listen\":8080,\"hosts\":{\"localhost\":{",
        "\"paths\":{\"/\":{\"proxy.connect\":[\"invalid-rule\"]}}}}}"
    );
    let bad_acl_res = standalone::parse_config("/site/silly.conf", bad_acl, bad_acl_cfg);
    assert(!bad_acl_res.ok);
}

fn check_connect_chained_and_zero_libcurl() {
    var cfg = standalone::Config {
    };
    let doc = str(
        "{\"listen\":8080,\"hosts\":{\"localhost\":{",
        "\"paths\":{\"/\":[{\"proxy.connect\":[\"+*:443\"]},{\"file.dir\":\"public\"}]}}}}"
    );
    let parsed = standalone::parse_config("/site/silly.conf", doc, cfg);
    assert(parsed.ok);
    assert(cfg.connect_actions == 1);
    assert(cfg.proxy_actions == 0);
    assert(cfg.actions.len == 2);
    assert(cfg.actions[0].kind == standalone::ActionKind.Connect);
    assert(cfg.actions[1].kind != standalone::ActionKind.Connect);
}

fn::main() {
    check_connect_compilation_and_inheritance();
    check_connect_rejections();
    check_connect_chained_and_zero_libcurl();
}
