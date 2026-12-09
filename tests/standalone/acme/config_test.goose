import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;

fn::main() {
    var config = standalone::Config {
    };
    let tls = "{port: 8443, ssl: {}}";
    let manual = "{port: 8443, ssl: {certificate-file: manual.pem, key-file: manual.key}}";
    let settings = "acme: {email: service@example.org, accept-tos: YES}\n";
    let www = str("  WWW.Example.ORG.:8443:\n    listen: ", tls, "\n    paths: {/: {file.dir: public}}\n");
    let other = "  static.example.org: {paths: {/: {file.dir: static}}}\n";
    let mixed = str(settings, "listen: ", manual, "\nhosts:\n", www, other);
    let parsed = standalone::parse_config("/site/server.conf", mixed, config);
    assert(parsed.ok);
    assert(config.acme.enabled);
    assert(config.acme.email == "service@example.org");
    assert(config.acme.state_dir == "/site/acme-state");
    assert(config.acme.challenge_port == 80);
    assert(config.acme.directory_url == "https://acme-staging-v02.api.letsencrypt.org/directory");
    assert(config.acme.loader.len == 0);
    assert(config.acme.directory_ca_file.len == 0);
    assert(config.tls_enabled);
    assert(config.tls_chain_path == "/site/manual.pem");
    assert(config.hosts[0].acme_name == "www.example.org");
    assert(config.hosts[0].tls_chain_path.len == 0);
    assert(config.hosts[1].acme_name.len == 0);
    assert(config.hosts[1].tls_key_path == "/site/manual.key");

    let include_path = str("/tmp/silly-acme-config-", time_ns());
    let account = str("email: service@example.org\naccept-tos: YES\nloader: acme-loader\n",
        "directory-ca-file: test.pem\nstate-dir: accounts\nchallenge-port: 5002\n",
        "directory-url: https://127.0.0.1:14000/dir\n");
    assert(write_file(include_path, account));
    let included = str("acme: !file ", include_path, "\nhosts:\n", www);
    assert(standalone::parse_config("/site/server.conf", included, config).ok);
    assert(delete_file(include_path));
    assert(config.acme.loader == "/tmp/acme-loader");
    assert(config.acme.directory_ca_file == "/tmp/test.pem");
    assert(config.acme.state_dir == "/tmp/accounts");
    assert(config.acme.challenge_port == 5002);
    assert(config.sources[config.acme.mark.source].path == include_path);
    for invalid in["*.example.org", "127.0.0.1", "[::1]", "name_with_gap.test", "-bad.test",
        "bad-.test", "example.org:8080"] {
        let input = str(settings, "hosts:\n  '", invalid, "': {listen: ", tls, ", paths: {/: {file.dir: public}}}\n");
        var rejected = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", input, rejected).ok);
        assert(!rejected.acme.enabled);
        assert(rejected.hosts.len == 0);
    }
    for policy in["email: x, accept-tos: YES", "email: a@b.test, accept-tos: NO", "accept-tos: YES",
        "email: a@b.test", "email: a@b.test, accept-tos: YES, challenge-port: 8443",
        "email: a@b.test, accept-tos: YES, challenge-port: 0", "email: a@b.test, accept-tos: YES, state-dir: ''",
        "email: a@b.test, accept-tos: YES, directory-url: http://test/dir",
        "email: a@b.test, accept-tos: YES, directory-url: https:///dir",
        "email: a@b.test, accept-tos: YES, directory-url: https://user@host/dir",
        "email: a@b.test, accept-tos: YES, loader: []", "email: a@b.test, accept-tos: YES, unknown: x"] {
        var rejected = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", str("acme: {", policy, "}\nhosts:\n", www), rejected).ok);
    }
    let repeated = str(settings, "hosts:\n", www, "  www.example.org: {listen: ", manual,
        ", paths: {/: {file.dir: static}}}\n");
    assert(!standalone::parse_config("site.conf", repeated, config).ok);
    assert(!standalone::parse_config("site.conf", str("hosts:\n", www), config).ok);
    assert(!standalone::parse_config("site.conf", str(settings, "listen: ", tls, "\nhosts:\n", other), config).ok);
    assert(standalone::parse_config("site.conf", mixed, config).ok);
    assert(config.acme.enabled);
}
