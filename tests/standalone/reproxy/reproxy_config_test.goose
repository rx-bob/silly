import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.config;
import cli.prepare_routes;

fn test_valid_reproxy_yaml() {
    var cfg = standalone::Config {
    };
    let yaml = "listen:\n  host: 127.0.0.1\n  port: 8080\nmax-delegations: 8\nreproxy: ON\nhosts:\n  \"127.0.0.1:8080\":\n    reproxy: OFF\n    paths:\n      \"/on\":\n        reproxy: ON\n        file.dir: /tmp\n      \"/off\":\n        file.dir: /tmp\n";
    let res = standalone::parse_config("test.yaml", yaml, cfg);
    assert(res.ok);
    assert(cfg.max_delegations == 8);
    assert(cfg.reproxy_declared && cfg.reproxy_enabled);
    assert(cfg.hosts.len == 1);
    assert(cfg.hosts[0].reproxy_declared && !cfg.hosts[0].reproxy_enabled);
    assert(cfg.paths.len == 2);
    assert(cfg.paths[0].reproxy_declared && cfg.paths[0].reproxy_enabled);
    assert(!cfg.paths[1].reproxy_declared);

    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    let _ = standalone::configure_routes(router, cfg);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(silly::plan_reproxy_enabled(plan));
    assert(silly::plan_max_delegations(plan) == 8);
}

fn test_invalid_reproxy_yaml() {
    var cfg = standalone::Config {
    };
    let bad_val = "listen:\n  host: 127.0.0.1\n  port: 8080\nreproxy: MAYBE\nhosts:\n  \"127.0.0.1:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n";
    assert(!standalone::parse_config("bad1.yaml", bad_val, cfg).ok);

    let bad_lim = "listen:\n  host: 127.0.0.1\n  port: 8080\nmax-delegations: 65\nhosts:\n  \"127.0.0.1:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n";
    assert(!standalone::parse_config("bad2.yaml", bad_lim, cfg).ok);

    let bad_scope = "listen:\n  host: 127.0.0.1\n  port: 8080\nhosts:\n  \"127.0.0.1:8080\":\n    max-delegations: 3\n    paths:\n      \"/\":\n        file.dir: /tmp\n";
    assert(!standalone::parse_config("bad3.yaml", bad_scope, cfg).ok);
}

fn main() {
    test_valid_reproxy_yaml();
    test_invalid_reproxy_yaml();
}
