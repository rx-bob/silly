import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import cli.config;
import cli.prepare;
import cli.site;

fn check_prepare_ok(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("acl_prepare_test.yaml", yaml, cfg);
    assert(res.ok);
    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    let failing = standalone::configure_routes(router, cfg);
    assert(router.issue.error == silly::RouteError.None);
    assert(failing.line == 0);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
}

fn check_prepare_err(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("acl_prepare_test.yaml", yaml, cfg);
    if !res.ok {
        return;
    }
    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    standalone::configure_routes(router, cfg);
    if router.issue.error != silly::RouteError.None {
        return;
    }
    let plan = silly::prepare(router);
    assert(plan.issue.error != silly::RouteError.None);
}

fn test_prepare_all_route_types() {
    let yaml = str(
        "listen: 8080\n",
        "acl.trusted-proxies:\n  - 10.0.0.0/8\n",
        "acl:\n  - action: allow\n    addr: 127.0.0.1/32\n",
        "hosts:\n  example.com:\n",
        "    acl.trusted-proxies: OFF\n",
        "    acl:\n      action: deny\n      path: /blocked\n",
        "    paths:\n",
        "      /files:\n        file.dir: .\n",
        "        acl:\n          - action: use\n            path: /files/alt\n",
        "            use:\n              file.dir: .\n",
        "      /proxy:\n        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        acl:\n          action: allow\n          method: GET\n",
        "      /fcgi:\n        fastcgi.connect:\n          host: 127.0.0.1\n          port: 9002\n",
        "        acl:\n          action: deny\n          method: DELETE\n",
        "      /redir:\n        redirect: https://example.com/new\n",
        "        acl:\n          action: allow\n          path: /redir\n",
        "      /status:\n        status: ON\n",
        "        acl:\n          action: allow\n          addr: 127.0.0.1/32\n",
        "      /metrics:\n        prometheus: ON\n",
        "        acl:\n          action: allow\n          addr: 127.0.0.1/32\n"
    );
    check_prepare_ok(yaml);
}

fn test_prepare_rejects_nested_use_and_bad_cidr() {
    let nested_use = str(
        "listen: 8080\n",
        "hosts:\n  example.com:\n    paths:\n      /files:\n        file.dir: .\n",
        "        acl:\n          action: use\n          use:\n            file.dir: .\n",
        "            acl:\n              action: use\n              use:\n                file.dir: .\n"
    );
    check_prepare_err(nested_use);
    check_prepare_err("listen: 8080\nacl.trusted-proxies: not-a-cidr\n");
}

fn main() {
    test_prepare_all_route_types();
    test_prepare_rejects_nested_use_and_bad_cidr();
}
