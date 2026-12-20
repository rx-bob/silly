import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import cli.config;
import cli.configuration.types;
import cli.directives;
import cli.prepare;
import client.http2_policy;

fn test_defaults_and_inheritance() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http2.ratio: 100\n",
        "proxy.http2.force-cleartext: OFF\n",
        "proxy.http2.max-concurrent-streams: 16\n",
        "hosts:\n",
        "  api.example.test:\n",
        "    proxy.http2.max-concurrent-streams: 8\n",
        "    paths:\n",
        "      /inherited:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n",
        "      /h2c:\n",
        "        proxy.reverse.url: http://127.0.0.1:8081\n",
        "        proxy.http2.force-cleartext: ON\n",
        "        proxy.http2.max-concurrent-streams: 4\n",
        "      /disabled:\n",
        "        proxy.reverse.url: http://127.0.0.1:9000\n",
        "        proxy.http2.ratio: 0\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions.len == 3);

    let inherited = config.actions[0];
    assert(inherited.http2_ratio == 100);
    assert(!inherited.http2_force_cleartext);
    assert(inherited.http2_max_concurrent_streams == 8);

    let h2c = config.actions[1];
    assert(h2c.http2_ratio == 100);
    assert(h2c.http2_force_cleartext);
    assert(h2c.http2_max_concurrent_streams == 4);

    let disabled = config.actions[2];
    assert(disabled.http2_ratio == 0);
    assert(!disabled.http2_force_cleartext);
    assert(disabled.http2_max_concurrent_streams == 8);
}

fn test_alias_and_default_values() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /default:\n",
        "        proxy.reverse.url: https://127.0.0.1:8443\n",
        "      /alias:\n",
        "        proxy.reverse.url: https://127.0.0.1:8444\n",
        "        proxy.http2.max-concurrent_streams: 32\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions[0].http2_ratio == 0);
    assert(!config.actions[0].http2_force_cleartext);
    assert(config.actions[0].http2_max_concurrent_streams == 100);
    assert(config.actions[1].http2_max_concurrent_streams == 32);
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
        "proxy.http2.ratio: 101\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http2.max-concurrent-streams: 0\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http2.force-cleartext: maybe\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.http2.max-concurrent-streams: 4\n",
        "proxy.http2.max-concurrent_streams: 8\n",
        "paths:\n",
        "  /:\n",
        "    proxy.reverse.url: https://127.0.0.1:8443\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "file.mime.types:\n",
        "  text/plain:\n",
        "    extensions: [\".txt\"]\n",
        "    proxy.http2.ratio: 100\n"
        ));
}

fn::main() {
    test_defaults_and_inheritance();
    test_alias_and_default_values();
    test_rejections();
    print("standalone http2 policy tests passed");
}
