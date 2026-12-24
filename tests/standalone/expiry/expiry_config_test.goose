import cli from "../../../cmd/silly-server";
import silly from "../../..";

import cli.config;
import cli.configuration.types;
import cli.directives;
import cli.yaml.nodes;

fn check_expiry_directive_table() {
    assert(standalone::directive_allowed("expires", standalone::DirectiveScope.Global, standalone::YamlKind.Scalar));
    assert(standalone::directive_allowed("expires", standalone::DirectiveScope.Host, standalone::YamlKind.Scalar));
    assert(standalone::directive_allowed("expires", standalone::DirectiveScope.Path, standalone::YamlKind.Scalar));
    assert(!standalone::directive_allowed(
        "expires",
        standalone::DirectiveScope.Extension,
        standalone::YamlKind.Scalar,
        ));
    assert(!standalone::directive_allowed("expires", standalone::DirectiveScope.Global, standalone::YamlKind.Mapping));
    assert(!standalone::directive_allowed("expires", standalone::DirectiveScope.Host, standalone::YamlKind.Sequence));
}

fn check_expiry_scopes_and_override() {
    var cfg = standalone::Config {
    };
    let yaml = "listen: 8080\nexpires: 1 day\nhosts:\n  example.com:\n    expires: 2 hours\n    paths:\n      /:\n        file.dir: public\n      /static:\n        expires: 30 days\n        file.dir: static\n      /events:\n        expires: OFF\n        file.dir: events\n";
    let res = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.expiry_declared);
    assert(cfg.expiry.enabled);
    assert(cfg.expiry.max_age_seconds == 86400);
    assert(cfg.hosts[0].expiry_declared);
    assert(cfg.hosts[0].expiry.enabled);
    assert(cfg.hosts[0].expiry.max_age_seconds == 7200);
    assert(!cfg.paths[0].expiry_declared);
    assert(cfg.paths[1].expiry_declared);
    assert(cfg.paths[1].expiry.enabled);
    assert(cfg.paths[1].expiry.max_age_seconds == 2592000);
    assert(cfg.paths[2].expiry_declared);
    assert(!cfg.paths[2].expiry.enabled);
}

fn check_expiry_json_and_errors() {
    var ok_json = standalone::Config {
    };
    let good = str(
        "{\"listen\":8080,\"expires\":\"10 minutes\",",
        "\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}",
    );
    assert(standalone::parse_config("/site/silly.conf", good, ok_json).ok);
    assert(ok_json.expiry_declared);
    assert(ok_json.expiry.max_age_seconds == 600);

    var bad_bare = standalone::Config {
    };
    let bare = str(
        "{\"listen\":8080,\"expires\":60,",
        "\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}",
    );
    assert(!standalone::parse_config("/site/silly.conf", bare, bad_bare).ok);
    assert(!bad_bare.expiry_declared);

    let bad_values: const u8[:][6] = [
        "-1 day",
        "1 week",
        "60",
        "9223372036854775807 days",
        "[]",
        "{a: 1}",
    ];
    for val in bad_values {
        var bad_cfg = standalone::Config {
        };
        let input = str(
            "listen: 8080\nexpires: ",
            val,
            "\nhosts:\n  localhost:\n    paths:\n      /:\n        file.dir: public\n",
        );
        let res = standalone::parse_config("/site/silly.conf", input, bad_cfg);
        assert(!res.ok);
        assert(!bad_cfg.expiry_declared);
    }
}

fn check_expiry_multi_action_and_alias() {
    var cfg = standalone::Config {
    };
    let yaml = "listen: 8080\nstash:\n  exp: &exp 15 minutes\nhosts:\n  localhost:\n    paths:\n      /:\n        - expires: *exp\n          file.dir: first\n        - file.dir: second\n";
    let res = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.paths[0].expiry_declared);
    assert(cfg.paths[0].expiry.enabled);
    assert(cfg.paths[0].expiry.max_age_seconds == 900);
}

fn check_expiry_directives() {
    check_expiry_directive_table();
    check_expiry_scopes_and_override();
    check_expiry_json_and_errors();
    check_expiry_multi_action_and_alias();
}
