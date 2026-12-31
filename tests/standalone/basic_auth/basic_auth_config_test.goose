import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;

import cli.config;
import cli.prepare_routes;

extern fn write_test_file(path: const u8[:], data: const u8[:]) -> i64 = "gs_os_write_file";

fn assert_true(cond: bool, msg: const u8[:]) {
    assert(cond);
}

fn setup_htpasswd(path: const u8[:]) {
    let n = write_test_file(path, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n");
    assert_true(n >= 0, "write htpasswd");
}

fn test_valid_scopes_and_off() {
    setup_htpasswd("/tmp/silly_ba_e3s2.htpasswd");
    var yaml: u8[>..] = [];
    yaml.append("listen: 8080\n");
    yaml.append("basic-auth:\n  file: silly_ba_e3s2.htpasswd\n  realm: GlobalRealm\n");
    yaml.append("hosts:\n  \"example.com:8080\":\n    basic-auth: OFF\n");
    yaml.append("    paths:\n      \"/private\":\n        basic-auth:\n");
    yaml.append("          file: /tmp/silly_ba_e3s2.htpasswd\n          realm: PathRealm\n");
    yaml.append("        file.dir: /private/tmp\n");
    var config = standalone::Config {
    };
    let res = standalone::parse_config("/tmp/silly_ba_e3s2.yaml", yaml[..], config);
    assert_true(res.ok, res.error);
    assert_true(config.global_basic_auth_id >= 0, "global basic-auth id");
    assert_true(config.hosts.len == 1, "one host");
    assert_true(config.hosts[0].basic_auth_id >= 0, "host basic-auth id");
    assert_true(config.basic_auth_configs[config.hosts[0].basic_auth_id].off, "host basic-auth off");
    assert_true(config.paths.len == 1, "one path");
    assert_true(config.paths[0].basic_auth_id >= 0, "path basic-auth id");
    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes
    };
    let mark = standalone::configure_routes(router, config);
    assert_true(router.issue.error == silly::RouteError.None, "configure_routes");
}

fn test_acl_use_basic_auth() {
    setup_htpasswd("/tmp/silly_ba_e3s2_acl.htpasswd");
    var yaml: u8[>..] = [];
    yaml.append("listen: 8080\n");
    yaml.append("acl:\n  - action: use\n    path:\n      prefix: /admin\n");
    yaml.append("    use:\n      basic-auth:\n        file: /tmp/silly_ba_e3s2_acl.htpasswd\n");
    yaml.append("        realm: Admin\n");
    yaml.append("hosts:\n  \"example.com:8080\":\n");
    yaml.append("    acl:\n      - action: use\n        path:\n          prefix: /host-admin\n");
    yaml.append("        use:\n          basic-auth:\n");
    yaml.append("            file: /tmp/silly_ba_e3s2_acl.htpasswd\n            realm: HostAdmin\n");
    yaml.append("    paths:\n      \"/\":\n        file.dir: /private/tmp\n");
    yaml.append("        acl:\n          - action: use\n            path:\n              prefix: /path-admin\n");
    yaml.append("            use:\n              basic-auth:\n");
    yaml.append("                file: /tmp/silly_ba_e3s2_acl.htpasswd\n                realm: PathAdmin\n");
    var config = standalone::Config {
    };
    let res = standalone::parse_config("/tmp/silly_ba_e3s2_acl.yaml", yaml[..], config);
    assert_true(res.ok, res.error);
    assert_true(config.acl_rules.len == 3, "three acl rules");
    assert_true(config.acl_rules[0].action == silly::AclAction.BasicAuth, "global acl BasicAuth");
    assert_true(config.acl_rules[1].action == silly::AclAction.BasicAuth, "host acl BasicAuth");
    assert_true(config.acl_rules[2].action == silly::AclAction.BasicAuth, "path acl BasicAuth");
    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes
    };
    let mark = standalone::configure_routes(router, config);
    assert_true(router.issue.error == silly::RouteError.None, "configure_routes");
}

fn test_invalid_configs() {
    setup_htpasswd("/tmp/silly_ba_e3s2.htpasswd");
    let bad_ht_path = "/tmp/silly_ba_e3s2_bad.htpasswd";
    assert_true(write_test_file(bad_ht_path, "alice:$2y$05$unsupported\n") >= 0, "write bad htpasswd");
    var mixed_acl: u8[>..] = [];
    mixed_acl.append("acl:\n  - action: use\n    use:\n      basic-auth:\n");
    mixed_acl.append("        file: /tmp/silly_ba_e3s2.htpasswd\n        realm: R\n      status: 200\n");
    let cases = [
        "basic-auth: ON\n",
        "basic-auth:\n  file: /tmp/silly_ba_e3s2.htpasswd\n  realm: R\n  extra: 1\n",
        "basic-auth:\n  file: /tmp/does_not_exist_silly_ba.htpasswd\n  realm: R\n",
        "basic-auth:\n  file: /tmp/silly_ba_e3s2_bad.htpasswd\n  realm: R\n",
        "basic-auth:\n  file: /tmp/silly_ba_e3s2.htpasswd\n  realm: \"\"\n",
        "basic-auth:\n  file: /tmp/silly_ba_e3s2.htpasswd\n  realm: \"bad\\r\\n\"\n",
        mixed_acl[..],
    ];
    for idx in cases.len {
        var config = standalone::Config {
        };
        let res = standalone::parse_config("/tmp/silly_ba_e3s2_bad.yaml", cases[idx], config);
        assert_true(!res.ok, "expected failure for invalid basic-auth config");
    }
}

fn main() {
    test_valid_scopes_and_off();
    test_acl_use_basic_auth();
    test_invalid_configs();
}
