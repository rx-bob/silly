import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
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
        "proxy.tunnel: on\n",
        "proxy.timeout.io: 60000\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    proxy.tunnel: OFF\n",
        "    proxy.timeout.io: 45000\n",
        "    paths:\n",
        "      /inherited-off:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "      /path-on:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.tunnel: On\n",
        "        proxy.timeout.io: 12000\n",
        "  b.example.test:\n",
        "    paths:\n",
        "      /inherited-on:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "      /path-off:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.tunnel: off\n",
        "        proxy.timeout.io: 5000\n"
    );
    var config = standalone::Config {
    };
    let parsed = standalone::parse_config("inline.yaml", yaml, config);
    assert(parsed.ok);
    assert(config.actions.len == 4);
    assert(!config.actions[0].tunnel);
    assert(config.actions[0].tunnel_io_timeout_ms == 45000);
    assert(config.actions[1].tunnel);
    assert(config.actions[1].tunnel_io_timeout_ms == 12000);
    assert(config.actions[2].tunnel);
    assert(config.actions[2].tunnel_io_timeout_ms == 60000);
    assert(!config.actions[3].tunnel);
    assert(config.actions[3].tunnel_io_timeout_ms == 5000);
}

fn test_default_off_and_server_options() {
    let off_yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /default:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n"
    );
    var off_config = standalone::Config {
    };
    let off_parsed = standalone::parse_config("default.yaml", off_yaml, off_config);
    assert(off_parsed.ok);
    assert(off_config.actions.len == 1);
    assert(!off_config.actions[0].tunnel);
    assert(off_config.actions[0].tunnel_io_timeout_ms == 30000);

    var off_prepared = standalone::PreparedSite {
    };
    standalone::prepare_settings(off_prepared, off_config);
    assert(!off_prepared.tunnel_enabled);
    let off_opts = standalone::site_options(off_prepared);
    assert(!off_opts.tunnel.enabled);
    assert(off_opts.tunnel.max_tunnels == 0);
    let off_h2 = silly::protocol_http2_limits(off_opts.protocols);
    assert(!off_h2.enable_connect_protocol);

    let on_yaml = str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /ws:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.tunnel: ON\n",
        "        proxy.timeout.io: 60000\n"
    );
    var on_config = standalone::Config {
    };
    let on_parsed = standalone::parse_config("tunnel.yaml", on_yaml, on_config);
    assert(on_parsed.ok);
    var on_prepared = standalone::PreparedSite {
    };
    standalone::prepare_settings(on_prepared, on_config);
    assert(on_prepared.tunnel_enabled);
    assert(on_prepared.tunnel_io_timeout_ms == 60000);
    let on_opts = standalone::site_options(on_prepared);
    assert(on_opts.tunnel.enabled);
    assert(on_opts.tunnel.max_tunnels > 0);
    assert(on_opts.tunnel.io_timeout_ms == 60000);
    let on_h2 = silly::protocol_http2_limits(on_opts.protocols);
    assert(on_h2.enable_connect_protocol);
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
        "        proxy.tunnel: MAYBE\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.tunnel: [ON]\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "file.custom-handler:\n",
        "  extension:\n",
        "    .txt:\n",
        "      proxy.tunnel: ON\n",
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
        "        proxy.timeout.io: 0\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.timeout.io: -1\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.timeout.io: 2147483648\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.timeout.io: 1.5\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /bad:\n",
        "        proxy.reverse.url: http://127.0.0.1:9001\n",
        "        proxy.timeout.io: [30000]\n"
        ));
    assert_rejected(str(
        "listen: {host: 127.0.0.1, port: 8080}\n",
        "file.custom-handler:\n",
        "  extension:\n",
        "    .txt:\n",
        "      proxy.timeout.io: 30000\n",
        "hosts:\n",
        "  a.example.test:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: .\n"
        ));
}

fn::main() {
    test_defaults_and_inheritance();
    test_default_off_and_server_options();
    test_rejections();
    print("standalone tunnel_config_test passed");
}
