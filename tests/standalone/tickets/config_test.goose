import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;

const HOSTS = "\nhosts: {one.test: {paths: {/: {file.dir: public}}}}";
const TLS = "listen: {port: 8443, ssl: {certificate-file: cert.pem, key-file: key.pem";

fn::main() {
    check_policy();
    check_ticket_origins();
    check_cap();
    check_inherited();
    check_managed();
}

fn check_policy() {
    var config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", str("listen: 8080", HOSTS), config).ok);
    assert(!config.tls_enabled);
    assert(config.tickets.enabled);
    assert(config.tickets.lifetime_seconds == 3600);
    assert(config.max_tickets == 4);
    let prefix = "ssl-session-resumption: {mode: ticket, lifetime: ";
    let suffix = "}\nlisten: 8080";
    for lifetime in[1, 604800] {
        assert(standalone::parse_config("site.conf", str(prefix, lifetime, suffix, HOSTS), config).ok);
        assert(config.tickets.lifetime_seconds == lifetime);
        assert(!config.tls_enabled);
    }
    assert(standalone::parse_config("site.conf",
        str("ssl-session-resumption: {mode: off}\nlisten: 8080", HOSTS), config).ok);
    assert(!config.tickets.enabled);
    assert(standalone::parse_config("site.conf",
        str("ssl-session-resumption: {mode: ticket, ticket-store: internal, ticket-cipher: AES-256-CBC, ticket-hash: SHA-256}\nlisten: 8080", HOSTS), config).ok);
    assert(config.tickets.enabled);
    let invalid = [
        "mode: all",
        "mode: cache",
        "mode: unknown",
        "lifetime: 0",
        "lifetime: 604801",
        "lifetime: 999999999999999999999999999999",
        "ticket-store: redis",
        "ticket-store: file",
        "ticket-file: local.yaml",
        "ticket-cipher: aes-128-cbc",
        "ticket-hash: sha1",
        "mode: ticket, mode: off",
    ];
    for fields in invalid {
        var rejected_config = standalone::Config {
        };
        let rejected = standalone::parse_config("site.conf",
            str("ssl-session-resumption: {", fields, "}\nlisten: 8080", HOSTS), rejected_config);
        assert(!rejected.ok);
        assert(rejected.source == "site.conf");
        assert(rejected.line == 1);
        assert(rejected_config.tickets.enabled);
        assert(rejected_config.tickets.lifetime_seconds == 3600);
    }
    let misplaced = str("listen: 8080\nhosts: {one.test: {ssl-session-resumption: {mode: off}, ",
        "paths: {/: {file.dir: public}}}}");
    assert(!standalone::parse_config("site.conf", misplaced, config).ok);
}

fn check_ticket_origins() {
    let path = str("/tmp/silly-ticket-policy-", time_ns());
    let input = str("ssl-session-resumption: !file ", path, "\nlisten: 8080", HOSTS);
    var config = standalone::Config {
    };
    assert(write_file(path, "mode: ticket\nlifetime: 604800\n"));
    assert(standalone::parse_config("site.conf", input, config).ok);
    assert(config.tickets.lifetime_seconds == 604800);
    assert(write_file(path, "mode: ticket\nticket-store: file\nticket-file: local.yaml\n"));
    assert(standalone::parse_config("site.conf", input, config).ok);
    assert(config.tickets.store_file);
    assert(config.tickets.file_path == "/tmp/local.yaml");
    assert(write_file(path, "mode: ticket\nlifetime: 604801\n"));
    let rejected = standalone::parse_config("site.conf", input, config);
    assert(!rejected.ok);
    assert(rejected.source == path);
    assert(rejected.line == 2);
    assert(delete_file(path));
}

fn check_cap() {
    var config = standalone::Config {
    };
    for cap in[0, 1, 4, 16] {
        assert(standalone::parse_config("site.conf",
            str(TLS, ", max-tickets: ", cap, "}}", HOSTS), config).ok);
        assert(config.tls_enabled);
        assert(config.max_tickets == cap);
    }
    for cap in["17", "-1", "text", "99999999999999999999999999"] {
        var rejected_config = standalone::Config {
        };
        let result = standalone::parse_config("site.conf",
            str(TLS, ", max-tickets: ", cap, "}}", HOSTS), rejected_config);
        assert(!result.ok);
        assert(result.line == 1);
        assert(rejected_config.max_tickets == 4);
    }
}

fn check_inherited() {
    var config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", str(TLS, ", max-tickets: 1}}", HOSTS), config).ok);
    assert(config.max_tickets == 1);
    let manual = "{port: 8443, ssl: {certificate-file: cert.pem, key-file: key.pem, max-tickets: ";
    let host = str("hosts: {one.test: {listen: ", manual, "1}}, paths: {/: {file.dir: public}}}, two.test: {listen: ",
        manual);
    let suffix = "}}, paths: {/: {file.dir: public}}}}";
    assert(standalone::parse_config("site.conf", str(host, "1", suffix), config).ok);
    assert(config.max_tickets == 1);
    assert(!standalone::parse_config("site.conf", str(host, "4", suffix), config).ok);
}

fn check_managed() {
    var config = standalone::Config {
    };
    let input = str("acme: {email: operator@example.test, accept-tos: YES, state-dir: private}\n",
        "hosts: {one.test: {listen: {port: 8443, ssl: {max-tickets: 0}}, paths: {/: {file.dir: public}}}}");
    assert(standalone::parse_config("site.conf", input, config).ok);
    assert(config.acme.enabled);
    assert(config.max_tickets == 0);
}
