import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;
import cli.configuration.types;

fn check_ok(yaml: const u8[:], cfg: standalone::Config&) {
    let res = standalone::parse_config("acl_test.yaml", yaml, cfg);
    assert(res.ok);
}

fn check_err(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("acl_test.yaml", yaml, cfg);
    assert(!res.ok);
}

fn test_valid_scopes_and_actions() {
    var cfg = standalone::Config {
    };
    check_ok(str(
        "listen: 8080\nacl.trusted-proxies:\n  - 10.0.0.0/8\n  - 192.168.1.0/24\n",
        "acl:\n  - action: allow\n    addr: 127.0.0.1/32\n",
        "  - action: deny\n    path:\n      prefix: /admin\n      not: true\n",
        "  - action: redirect\n    location: https://example.com/login\n    status: 307\n",
        "    method:\n      - GET\n      - POST\n",
        "  - action: respond\n    status: 403\n    headers:\n      x-acl: blocked\n",
        "    body: forbidden\n    header:\n      name: x-token\n      present: true\n",
        "      ignore_case: true\n    user_agent:\n      contains: bot\n",
        "      ignore_case: true\n",
        "  - action: use\n    path: /static\n    use:\n      file.dir: /var/www\n",
        "hosts:\n  example.com:\n    acl.trusted-proxies: OFF\n",
        "    acl:\n      action: deny\n      addr:\n        cidrs: [172.16.0.0/12]\n",
        "        forwarded: false\n        not: true\n",
        "    paths:\n      /api:\n        file.dir: /var/www\n        acl.trusted-proxies: []\n",
        "        acl:\n          action: allow\n          user_agent: curl/8.0\n"
        ), cfg);
    assert(cfg.global_acl_trusted_declared);
    assert(cfg.global_acl_trusted_count == 2);
    assert(cfg.global_acl_count == 5);
    assert(cfg.hosts.len == 1);
    assert(cfg.hosts[0].acl_trusted_declared);
    assert(cfg.hosts[0].acl_trusted_count == 0);
    assert(cfg.hosts[0].acl_count == 1);
    assert(cfg.paths.len == 1);
    assert(cfg.paths[0].acl_trusted_declared);
    assert(cfg.paths[0].acl_trusted_count == 0);
    assert(cfg.paths[0].acl_count == 1);
}

fn test_invalid_configs() {
    check_err("listen: 127.0.0.1:8080\nacl.trusted-proxies: not-a-cidr\n");
    check_err("listen: 127.0.0.1:8080\nacl: []\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: unknown\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: allow\n  status: 200\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: redirect\n  location: https://example.com\n  status: 200\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: respond\n  status: 999\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: respond\n  status: 403\n  headers:\n    Content-Length: 5\n");
    check_err(str(
        "listen: 127.0.0.1:8080\nacl:\n  action: respond\n  status: 403\n",
        "  headers:\n    Transfer-Encoding: chunked\n"
        ));
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: allow\n  path: no-leading-slash\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: allow\n  method: get\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: allow\n  addr: []\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: allow\n  unknown_key: 1\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: use\n  use:\n    use:\n      file.dir: /tmp\n");
    check_err("listen: 127.0.0.1:8080\nacl:\n  action: use\n  use:\n    acl:\n      action: deny\n");
}

fn::main() {
    test_valid_scopes_and_actions();
    test_invalid_configs();
}
