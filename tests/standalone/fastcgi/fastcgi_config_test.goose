namespace standalone_fastcgi_config_test;

import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.config;
import cli.configuration.scopes;
import cli.configuration.types;
import cli.descriptor_budget;
import cli.yaml.reader;

fn expect(cond: bool) {
    assert(cond);
}

fn load_yaml(src: const u8[:], cfg: standalone::Config&) -> standalone::ConfigResult {
    var full: u8[>..] = [];
    full.append("listen: 8080\n");
    full.append(src);
    var doc = standalone::YamlDocument {
    };
    if !standalone::read_yaml(doc, "test.yaml", full) {
        return standalone::ConfigResult {
            error: doc.error,
        };
    }
    return standalone::compile_config(doc, cfg);
}

fn test_scalar_and_mappings() {
    var yaml: u8[>..] = [];
    yaml.append("hosts:\n  \"example.com\":\n    paths:\n      \"/scalar\":\n        fastcgi.connect: 9000\n");
    yaml.append("      \"/tcp\":\n        fastcgi.connect:\n          type: tcp\n          host: localhost\n");
    yaml.append("          port: 9001\n      \"/unix\":\n        fastcgi.connect:\n          type: unix\n");
    yaml.append("          host: ignored.example\n          port: /tmp/php.sock\n");
    var cfg = standalone::Config {
    };
    let res = load_yaml(yaml, cfg);
    expect(res.ok);
    expect(cfg.fastcgi_endpoints.len == 3);
    let e0 = cfg.fastcgi_endpoints[0];
    let e1 = cfg.fastcgi_endpoints[1];
    let e2 = cfg.fastcgi_endpoints[2];
    expect(e0.kind == standalone::FastCgiConnectKind.Tcp && e0.port == 9000);
    expect(e0.host == "127.0.0.1");
    expect(e1.kind == standalone::FastCgiConnectKind.Tcp && e1.port == 9001);
    expect(e1.host == "localhost");
    expect(e2.kind == standalone::FastCgiConnectKind.Unix);
    expect(e2.unix_path == "/tmp/php.sock");
    expect(e2.host.len == 0);
}

fn test_timeout_inheritance() {
    var yaml: u8[>..] = [];
    yaml.append("fastcgi.timeout.io: 10000\nfastcgi.timeout.keepalive: 5000\nhosts:\n");
    yaml.append("  \"example.com\":\n    fastcgi.timeout.io: 20000\n    paths:\n      \"/inherited\":\n");
    yaml.append("        fastcgi.connect: 9000\n      \"/overridden\":\n        fastcgi.timeout.keepalive: 1500\n");
    yaml.append("        fastcgi.connect: 9001\n      \"/ext\":\n        file.dir: /tmp\n");
    yaml.append("        file.custom-handler:\n");
    yaml.append("          extension: .php\n          fastcgi.timeout.io: 45000\n          fastcgi.connect: 9002\n");
    var cfg = standalone::Config {
    };
    let res = load_yaml(yaml, cfg);
    expect(res.ok);
    expect(cfg.fastcgi_endpoints.len == 3);
    let e0 = cfg.fastcgi_endpoints[0];
    let e1 = cfg.fastcgi_endpoints[1];
    let e2 = cfg.fastcgi_endpoints[2];
    expect(e0.io_timeout_ms == 20000 && e0.keepalive_timeout_ms == 5000);
    expect(e1.io_timeout_ms == 20000 && e1.keepalive_timeout_ms == 1500);
    expect(e2.io_timeout_ms == 45000 && e2.keepalive_timeout_ms == 5000);
}

fn test_fallback_chain() {
    var yaml: u8[>..] = [];
    yaml.append("hosts:\n  \"example.com\":\n    paths:\n      \"/\":\n");
    yaml.append("        - file.dir: /tmp\n        - fastcgi.connect: 9000\n");
    var cfg = standalone::Config {
    };
    let res = load_yaml(yaml, cfg);
    expect(res.ok);
    expect(cfg.actions.len == 2);
    expect(cfg.actions[0].kind == standalone::ActionKind.File);
    expect(cfg.actions[1].kind == standalone::ActionKind.FastCgi);
}

fn expect_invalid(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let res = load_yaml(yaml, cfg);
    expect(!res.ok);
}

fn test_invalid_configs() {
    var c0: u8[>..] = [];
    c0.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        file.custom-handler:\n          extension: .php\n");
    c0.append("          silly.file: text/plain\n          fastcgi.connect: 9000\n");
    expect_invalid(c0);

    var c1: u8[>..] = [];
    c1.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.connect:\n          port: 9000\n");
    c1.append("          bogus: 1\n");
    expect_invalid(c1);

    var c2: u8[>..] = [];
    c2.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.connect:\n          type: udp\n");
    c2.append("          port: 9000\n");
    expect_invalid(c2);

    expect_invalid("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.connect: 0\n");
    var c4: u8[>..] = [];
    c4.append("fastcgi.timeout.io: 0\nhosts:\n  \"a\":\n");
    c4.append("    paths:\n      \"/\":\n        fastcgi.connect: 9000\n");
    expect_invalid(c4);
    var c5: u8[>..] = [];
    c5.append("fastcgi.timeout.keepalive: -1\nhosts:\n  \"a\":\n");
    c5.append("    paths:\n      \"/\":\n        fastcgi.connect: 9000\n");
    expect_invalid(c5);

    var c6: u8[>..] = [];
    c6.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.connect:\n          type: unix\n");
    c6.append("          port: /");
    for _ in 103 {
        c6.append("a");
    }
    c6.append("\n");
    expect_invalid(c6);
}

fn test_descriptor_budget() {
    expect(standalone::fastcgi_descriptor_count(0) == 0);
    expect(standalone::fastcgi_descriptor_count(3) == 3);
}

fn test_fastcgi_spawn_and_settings() {
    var yaml: u8[>..] = [];
    yaml.append("fastcgi.document_root: /var/www/global\n");
    yaml.append("fastcgi.send-delegated-uri: ON\n");
    yaml.append("hosts:\n  \"example.com\":\n    fastcgi.document_root: /var/www/host\n    paths:\n");
    yaml.append("      \"/app\":\n        fastcgi.spawn: \"exec php-cgi\"\n");
    yaml.append("      \"/user\":\n        fastcgi.send-delegated-uri: off\n");
    yaml.append("        fastcgi.spawn:\n          command: \"exec /usr/bin/fcgi\"\n          user: www-data\n");
    yaml.append("      \"/ext\":\n        file.dir: /tmp\n        fastcgi.document_root: /var/www/path\n");
    yaml.append("        file.custom-handler:\n          extension: .php\n");
    yaml.append("          fastcgi.document_root: /var/www/ext\n          fastcgi.send-delegated-uri: On\n");
    yaml.append("          fastcgi.spawn: \"/usr/bin/php-cgi\"\n");
    var cfg = standalone::Config {
    };
    let res = load_yaml(yaml, cfg);
    expect(res.ok);
    expect(cfg.fastcgi_spawns.len == 3);
    expect(cfg.fastcgi_endpoints.len == 3);
    expect(cfg.fastcgi_spawns[0].command == "exec php-cgi" && !cfg.fastcgi_spawns[0].has_user);
    expect(cfg.fastcgi_spawns[1].command == "exec /usr/bin/fcgi");
    expect(cfg.fastcgi_spawns[1].has_user && cfg.fastcgi_spawns[1].user == "www-data");
    expect(cfg.fastcgi_spawns[2].command == "/usr/bin/php-cgi");
    let e0 = cfg.fastcgi_endpoints[0];
    let e1 = cfg.fastcgi_endpoints[1];
    let e2 = cfg.fastcgi_endpoints[2];
    expect(e0.kind == standalone::FastCgiConnectKind.Unix && e0.spawn_index == 0);
    expect(e0.document_root == "/var/www/host" && e0.document_root_explicit);
    expect(e0.send_delegated_uri && e0.send_delegated_uri_explicit);
    expect(e1.spawn_index == 1 && !e1.send_delegated_uri && e1.send_delegated_uri_explicit);
    expect(e2.spawn_index == 2 && e2.document_root == "/var/www/ext" && e2.document_root_explicit);
    expect(e2.send_delegated_uri && e2.send_delegated_uri_explicit);
    expect(cfg.actions[2].fastcgi_doc_root_id >= 0);
    expect(cfg.fastcgi_doc_roots[cfg.actions[2].fastcgi_doc_root_id] == "/var/www/path");
    expect(cfg.actions[2].fastcgi_send_delegated_uri_set && cfg.actions[2].fastcgi_send_delegated_uri);
}

fn test_fastcgi_spawn_invalid() {
    var c0: u8[>..] = [];
    c0.append("fastcgi.spawn: \"php-cgi\"\nhosts:\n  \"a\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n");
    expect_invalid(c0);

    var c1: u8[>..] = [];
    c1.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.spawn: \"php-cgi\"\n");
    c1.append("        fastcgi.connect: 9000\n");
    expect_invalid(c1);

    var c2: u8[>..] = [];
    c2.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        file.custom-handler:\n          extension: .php\n");
    c2.append("          silly.file: text/plain\n          fastcgi.spawn: \"php-cgi\"\n");
    expect_invalid(c2);

    var c3: u8[>..] = [];
    c3.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.spawn:\n");
    c3.append("          command: \"php-cgi\"\n          bogus: 1\n");
    expect_invalid(c3);

    var c4: u8[>..] = [];
    c4.append("hosts:\n  \"a\":\n    paths:\n      \"/\":\n        fastcgi.spawn: \"\"\n");
    expect_invalid(c4);

    var c5: u8[>..] = [];
    c5.append("hosts:\n  \"a\":\n    fastcgi.send-delegated-uri: MAYBE\n    paths:\n      \"/\":\n");
    c5.append("        file.dir: /tmp\n");
    expect_invalid(c5);

    var c6: u8[>..] = [];
    c6.append("hosts:\n  \"a\":\n    paths:\n");
    var i: i64 = 0;
    while i < 17 {
        c6.append("      \"/p");
        c6.push(('a' + i) as u8);
        c6.append("\":\n        fastcgi.spawn: \"php-cgi\"\n");
        i += 1;
    }
    expect_invalid(c6);
}

fn::main() {
    standalone_fastcgi_config_test::test_scalar_and_mappings();
    standalone_fastcgi_config_test::test_timeout_inheritance();
    standalone_fastcgi_config_test::test_fallback_chain();
    standalone_fastcgi_config_test::test_invalid_configs();
    standalone_fastcgi_config_test::test_descriptor_budget();
    standalone_fastcgi_config_test::test_fastcgi_spawn_and_settings();
    standalone_fastcgi_config_test::test_fastcgi_spawn_invalid();
}
