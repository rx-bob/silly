import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import cli.backends.resources;
import cli.config;
import cli.configuration.types;
import cli.prepare;
import cli.site;
import client.types;

fn test_defaults_and_inheritance() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.ssl.verify-peer: OFF\n",
        "proxy.ssl.session-cache: { lifetime: 120, capacity: 64 }\n",
        "hosts:\n",
        "  api.example.test:\n",
        "    paths:\n",
        "      /inherited:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n",
        "      /overridden:\n",
        "        proxy.reverse.url: https://127.0.0.1:9443\n",
        "        proxy.ssl.verify-peer: ON\n",
        "        proxy.ssl.session-cache: OFF\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    if !parsed.ok {
        print("parse_config error:", parsed.error, "line:", parsed.line);
    }
    assert(parsed.ok);
    assert(config.actions.len == 2);

    let inherited = config.actions[0];
    assert(inherited.tls_verify == silly_client::UpstreamTlsVerify.Skip);
    assert(inherited.tls_cache_mode == silly_client::UpstreamTlsSessionCacheMode.Enabled);
    assert(inherited.tls_cache_lifetime == 120);
    assert(inherited.tls_cache_capacity == 64);
    assert(inherited.tls_cache_scope == silly_client::UpstreamTlsSessionCacheScope.Client);
    assert(inherited.tls_cache_scope_id > 0);

    let overridden = config.actions[1];
    assert(overridden.tls_verify == silly_client::UpstreamTlsVerify.Verify);
    assert(overridden.tls_cache_mode == silly_client::UpstreamTlsSessionCacheMode.Disabled);
    assert(overridden.tls_cache_scope == silly_client::UpstreamTlsSessionCacheScope.Path);
    assert(overridden.tls_cache_scope_id > inherited.tls_cache_scope_id);
}

fn test_invalid_configs_rejected() {
    let cases: const u8[:][6] = [
        "listen: {host: 127.0.0.1, port: 8080}\nproxy.ssl.session-cache:\n  lifetime: 10\nhosts:\n  \"a\":\n    paths:\n      /: { proxy.reverse.url: \"https://127.0.0.1:8443\" }\n",
        "listen: {host: 127.0.0.1, port: 8080}\nproxy.ssl.session-cache:\n  capacity: 10\nhosts:\n  \"a\":\n    paths:\n      /: { proxy.reverse.url: \"https://127.0.0.1:8443\" }\n",
        "listen: {host: 127.0.0.1, port: 8080}\nproxy.ssl.session-cache:\n  lifetime: 0\n  capacity: 10\nhosts:\n  \"a\":\n    paths:\n      /: { proxy.reverse.url: \"https://127.0.0.1:8443\" }\n",
        "listen: {host: 127.0.0.1, port: 8080}\nproxy.ssl.session-cache:\n  lifetime: 10\n  capacity: 10\n  extra: 1\nhosts:\n  \"a\":\n    paths:\n      /: { proxy.reverse.url: \"https://127.0.0.1:8443\" }\n",
        "listen: {host: 127.0.0.1, port: 8080}\nproxy.ssl.cafile: /nonexistent/silly-missing-ca-12345.pem\nhosts:\n  \"a\":\n    paths:\n      /: { proxy.reverse.url: \"https://127.0.0.1:8443\" }\n",
        "listen: {host: 127.0.0.1, port: 8080}\nfile.custom-handler:\n  extension: .txt\n  proxy.ssl.verify-peer: OFF\nhosts:\n  \"a\":\n    paths:\n      /: { file.dir: . }\n",
    ];
    for yaml in cases {
        var config = standalone::Config {
        };
        let parsed = standalone::parse_config("invalid.yaml", yaml, config);
        assert(!parsed.ok);
    }
}

fn test_valid_cafile_deduplication() {
    let ca_path = "/tmp/silly_tls_policy_test_ca.pem";
    assert(write_file(ca_path, "dummy-ca"));
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.ssl.cafile: ", ca_path, "\n",
        "hosts:\n",
        "  \"a\":\n",
        "    paths:\n",
        "      /one:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n",
        "      /two:\n",
        "        proxy.reverse.url: https://127.0.0.1:9443\n",
        "        proxy.ssl.cafile: ", ca_path, "\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("ca.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.upstream_tls_ca_spans.len == 1);
    assert(config.actions[0].tls_ca_index == 0);
    assert(config.actions[1].tls_ca_index == 0);
}

fn::main() {
    test_defaults_and_inheritance();
    test_invalid_configs_rejected();
    test_valid_cafile_deduplication();
    print("standalone tls policy tests passed");
}
