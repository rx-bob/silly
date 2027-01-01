import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import cli.config;
import cli.prepare;
import cli.site;

fn test_parse_resolver_threads() {
    var cfg = standalone::Config {
    };
    let ok_default = standalone::parse_config("default.yaml",
        "hosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(ok_default.ok);
    assert(cfg.name_resolution_threads == 32);

    let ok_custom = standalone::parse_config("custom.yaml",
        "num-name-resolution-threads: 8\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(ok_custom.ok);
    assert(cfg.name_resolution_threads == 8);

    let ok_min = standalone::parse_config("min.yaml",
        "num-name-resolution-threads: 1\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(ok_min.ok);
    assert(cfg.name_resolution_threads == 1);

    let ok_max = standalone::parse_config("max.yaml",
        "num-name-resolution-threads: 64\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(ok_max.ok);
    assert(cfg.name_resolution_threads == 64);

    let bad_zero = standalone::parse_config("zero.yaml",
        "num-name-resolution-threads: 0\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(!bad_zero.ok);

    let bad_neg = standalone::parse_config("neg.yaml",
        "num-name-resolution-threads: -1\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(!bad_neg.ok);

    let bad_over = standalone::parse_config("over.yaml",
        "num-name-resolution-threads: 65\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(!bad_over.ok);

    let bad_str = standalone::parse_config("str.yaml",
        "num-name-resolution-threads: fast\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(!bad_str.ok);

    let bad_json_quoted = standalone::parse_config("quoted.json",
        "{\"num-name-resolution-threads\": \"32\", \"hosts\": {\"127.0.0.1:8080\": {\"listen\": {\"port\": 8080}, \"paths\": {\"/\": {\"file.dir\": \".\"}}}}}",
        cfg);
    assert(!bad_json_quoted.ok);

    let bad_scope = standalone::parse_config("scope.yaml",
        "hosts:\n  \"127.0.0.1:8080\":\n    num-name-resolution-threads: 8\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(!bad_scope.ok);
}

fn test_prepare_propagation() {
    var cfg = standalone::Config {
    };
    let parsed = standalone::parse_config("prop.yaml",
        "num-name-resolution-threads: 12\nhosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n      \"/\":\n        file.dir: .\n",
        cfg);
    assert(parsed.ok);
    var prepared = standalone::PreparedSite {
    };
    standalone::prepare_settings(prepared, cfg);
    assert(prepared.app.name_resolution_threads == 12);
    let opts = standalone::resolver_options_for_site(prepared.app);
    assert(silly::valid_resolver_options(opts));
    assert(opts.max_threads == 12);
}

fn main() {
    test_parse_resolver_threads();
    test_prepare_propagation();
}
