import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import h3 from "../../../packages/client/h3";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import cli.config;
import cli.configuration.types;
import cli.directives;
import cli.prepare;
import client.http3_policy;

fn test_defaults_and_inheritance() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http3.ratio: 100\n",
        "proxy.http3.ecn: off\n",
        "proxy.http3.max-concurrent-streams: 16\n",
        "hosts:\n",
        "  api.example.test:\n",
        "    proxy.http3.max-concurrent-streams: 8\n",
        "    paths:\n",
        "      /inherited:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n",
        "      /ecn:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n",
        "        proxy.http3.ecn: ON\n",
        "        proxy.http3.max-concurrent-streams: 4\n",
        "      /disabled:\n",
        "        proxy.reverse.url: https://127.0.0.1:9000\n",
        "        proxy.http3.ratio: 0\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions.len == 3);

    let inherited = config.actions[0];
    assert(inherited.http3_ratio == 100);
    assert(!inherited.http3_ecn);
    assert(inherited.http3_max_concurrent_streams == 8);

    let ecn = config.actions[1];
    assert(ecn.http3_ratio == 100);
    assert(ecn.http3_ecn);
    assert(ecn.http3_max_concurrent_streams == 4);

    let disabled = config.actions[2];
    assert(disabled.http3_ratio == 0);
    assert(!disabled.http3_ecn);
    assert(disabled.http3_max_concurrent_streams == 8);
}

fn test_default_values() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /default:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions[0].http3_ratio == 0);
    assert(!config.actions[0].http3_ecn);
    assert(config.actions[0].http3_max_concurrent_streams == 100);
}

fn assert_rejected(yaml: const u8[:]) {
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("bad.yaml", yaml, config);
    assert(!parsed.ok);
}

fn test_rejections() {
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http3.ratio: 101\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http3.ratio: -1\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http3.max-concurrent-streams: 0\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http3.max-concurrent-streams: 2147483648\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http3.ecn: MAYBE\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
}

fn::main() {
    test_defaults_and_inheritance();
    test_default_values();
    test_rejections();
    print("standalone http3 policy tests passed");
}
