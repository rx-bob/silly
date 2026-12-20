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

fn test_defaults_and_inheritance() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "proxy.expect: on\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    proxy.expect: OFF\n",
        "    paths:\n",
        "      /inherited-off:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "      /path-on:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.expect: On\n",
        "  b.example.test:\n",
        "    paths:\n",
        "      /inherited-on:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "      /path-off:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.expect: off\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions.len == 4);
    assert(!config.actions[0].expect);
    assert(config.actions[1].expect);
    assert(config.actions[2].expect);
    assert(!config.actions[3].expect);
}

fn test_default_off() {
    let yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /default:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("default.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions.len == 1);
    assert(!config.actions[0].expect);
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
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.expect: FORWARD\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.expect: [ON]\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "file.custom-handler:\n",
        "  extension:\n",
        "    .txt:\n",
        "      proxy.expect: ON\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: .\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.header.set: \"Expect: 100-continue\"\n"
        ));
}

fn::main() {
    test_defaults_and_inheritance();
    test_default_off();
    test_rejections();
    print("standalone expect_policy_test passed");
}
