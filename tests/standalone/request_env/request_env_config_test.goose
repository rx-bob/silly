import cli from "../../../cmd/silly-server";
import silly from "../../..";

import cli.config;
import cli.configuration.types;
import cli.directives;

fn assert_invalid_env_config(input: const u8[:]) {
    var bad = standalone::Config {
    };
    let r = standalone::parse_config("site.conf", input, bad);
    assert(!r.ok);
}

fn check_request_env_directives() {
    var cfg = standalone::Config {
    };
    let yaml = str(
        "listen: 8080\nsetenv:\n  GLOBAL_A: g1\n  EMPTY_V: ''\nunsetenv:\n  - OLD_V\n",
        "hosts:\n  localhost:\n    setenv:\n      HOST_B: h1\n    unsetenv: GLOBAL_A\n",
        "    paths:\n      /:\n        file.dir: public\n        setenv:\n",
        "          SAME: from_set\n        unsetenv: SAME\n",
    );
    let res = standalone::parse_config("site.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.global_env_count == 3);
    assert(cfg.env_rules[0].unset);
    assert(!cfg.env_rules[1].unset);
    assert(!cfg.env_rules[2].unset);
    assert(cfg.hosts[0].env_count == 2);
    assert(cfg.env_rules[cfg.hosts[0].env_start].unset);
    assert(!cfg.env_rules[cfg.hosts[0].env_start + 1].unset);
    assert(cfg.paths[0].env_count == 2);
    assert(cfg.env_rules[cfg.paths[0].env_start].unset);
    assert(!cfg.env_rules[cfg.paths[0].env_start + 1].unset);

    var empty_cfg = standalone::Config {
    };
    let empty_yaml = str(
        "listen: 8080\nsetenv: {}\nunsetenv: []\nhosts:\n",
        "  localhost:\n    paths:\n      /: {file.dir: public}\n",
    );
    assert(standalone::parse_config("site.conf", empty_yaml, empty_cfg).ok);
    assert(empty_cfg.global_env_count == 0);

    let host_tail = "\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}";
    assert_invalid_env_config(
        "listen: 8080\nsetenv: scalar\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(
        "listen: 8080\nsetenv: [a]\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(
        "listen: 8080\nunsetenv: {A: B}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(
        "listen: 8080\nsetenv: {1BAD: ok}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(
        "listen: 8080\nsetenv: {'A=B': ok}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(str("{\"listen\":8080,\"setenv\":{\"GOOD\":123},", host_tail));
    assert_invalid_env_config(
        "listen: 8080\nsetenv: {GOOD: [1]}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(str("{\"listen\":8080,\"unsetenv\":123,", host_tail));
    assert_invalid_env_config(
        "listen: 8080\nunsetenv: [1BAD]\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
    );
    assert_invalid_env_config(
        str("{\"listen\":8080,\"setenv\":{\"GOOD\":\"bad\\nval\"},", host_tail),
    );
    assert_invalid_env_config(
        str("{\"listen\":8080,\"setenv\":{\"GOOD\":\"bad\\u0000val\"},", host_tail),
    );
}
