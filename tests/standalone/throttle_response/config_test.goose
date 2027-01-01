import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.config;
import cli.configuration.types;

fn test_global_host_path_inheritance() {
    var cfg = standalone::Config {
    };
    let yaml = str(
        "listen: 8080\n",
        "throttle-response: ON\n",
        "hosts:\n",
        "  \"127.0.0.1:8080\":\n",
        "    throttle-response: OFF\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: /tmp\n",
        "      /slow:\n",
        "        throttle-response: ON\n",
        "        file.dir: /tmp\n",
    );
    let res = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.global_throttle_response_id >= 0);
    assert(cfg.throttle_response_configs[cfg.global_throttle_response_id].enabled);
    assert(cfg.hosts[0].throttle_response_id >= 0);
    assert(!cfg.throttle_response_configs[cfg.hosts[0].throttle_response_id].enabled);
    assert(cfg.paths[0].throttle_response_id == -1);
    assert(cfg.paths[1].throttle_response_id >= 0);
    assert(cfg.throttle_response_configs[cfg.paths[1].throttle_response_id].enabled);
}

fn test_invalid_values_and_shapes_rejected() {
    var cfg1 = standalone::Config {
    };
    let y1 = str(
        "throttle-response: MAYBE\n",
        "hosts:\n  \"127.0.0.1:8080\":\n    paths:\n      /:\n        file.dir: /tmp\n",
    );
    assert(!standalone::parse_config("/site/silly.conf", y1, cfg1).ok);

    var cfg2 = standalone::Config {
    };
    let y2 = str(
        "throttle-response: [ON]\n",
        "hosts:\n  \"127.0.0.1:8080\":\n    paths:\n      /:\n        file.dir: /tmp\n",
    );
    assert(!standalone::parse_config("/site/silly.conf", y2, cfg2).ok);

    var cfg3 = standalone::Config {
    };
    let y3 = str(
        "hosts:\n  \"127.0.0.1:8080\":\n    paths:\n      /:\n",
        "        file.custom-handler:\n          extension: .cgi\n",
        "          throttle-response: ON\n        file.dir: /tmp\n",
    );
    assert(!standalone::parse_config("/site/silly.conf", y3, cfg3).ok);
}

fn main() {
    test_global_host_path_inheritance();
    test_invalid_values_and_shapes_rejected();
}
