import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.config;
import cli.configuration.types;
import cli.directives;

fn expect_invalid_dos(yaml_text: const u8[:]) {
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("/site/silly.conf", yaml_text, cfg);
    assert(!res.ok);
}

fn check_valid_scopes_and_defaults() {
    var cfg = standalone::Config {
    };
    let yaml_text = str(
        "listen: 8080\n",
        "dos-detector:\n",
        "  period: 10\n",
        "  threshold: 100\n",
        "  cache-size: 256\n",
        "hosts:\n",
        "  \"example.com\":\n",
        "    dos-detector: OFF\n",
        "    paths:\n",
        "      \"/api\":\n",
        "        dos-detector:\n",
        "          period-ms: 500\n",
        "          threshold: 20\n",
        "          ban-period-ms: 3000\n",
        "          cache-size: 128\n",
        "          forwarded: false\n",
        "          status: 429\n",
        "          retry-after: true\n",
        "          headers:\n",
        "            x-blocked: \"1\"\n",
        "          body: \"slow down\"\n",
        "        file.dir: \"public\"\n",
    );
    let res = standalone::parse_config("/site/silly.conf", yaml_text, cfg);
    assert(res.ok);
    assert(cfg.global_dos_detector_id == 0);
    let g = cfg.dos_detector_configs[0];
    assert(!g.off);
    assert(g.period_ms == 10000);
    assert(g.threshold == 100);
    assert(g.ban_period_ms == 0);
    assert(g.cache_size == 256);
    assert(g.forwarded);
    assert(g.status_code == 403);
    assert(!g.retry_after);

    assert(cfg.hosts[0].dos_detector_id == 1);
    assert(cfg.dos_detector_configs[1].off);

    assert(cfg.paths[0].dos_detector_id == 2);
    let p = cfg.dos_detector_configs[2];
    assert(!p.off);
    assert(p.period_ms == 500);
    assert(p.threshold == 20);
    assert(p.ban_period_ms == 3000);
    assert(p.cache_size == 128);
    assert(!p.forwarded);
    assert(p.status_code == 429);
    assert(p.retry_after);
    assert(p.header_count == 1);
    assert(p.body_len == 9);
    assert(cfg.actions.len == 1);
}

fn check_acl_use_dos_detector() {
    var cfg = standalone::Config {
    };
    let yaml_text = str(
        "listen: 8080\n",
        "acl:\n",
        "  - action: use\n",
        "    path: \"/login\"\n",
        "    use:\n",
        "      dos-detector:\n",
        "        period: 5\n",
        "        threshold: 10\n",
        "        cache-size: 64\n",
        "hosts:\n",
        "  \"example.com\":\n",
        "    paths:\n",
        "      \"/\":\n",
        "        file.dir: \"public\"\n",
    );
    let res = standalone::parse_config("/site/silly.conf", yaml_text, cfg);
    assert(res.ok);
    assert(cfg.acl_rules.len == 1);
    assert(cfg.acl_rules[0].action == silly::AclAction.DosDetector);
    assert(cfg.acl_rules[0].use_action_id == 0);
    assert(cfg.actions.len == 1);
}

fn check_invalid_dos_configs() {
    expect_invalid_dos("dos-detector: invalid\n");
    expect_invalid_dos("dos-detector:\n  period: 1\n  threshold: 1\n  cache-size: 1\n  bogus: 1\n");
    expect_invalid_dos("dos-detector:\n  period: 1\n  period-ms: 1000\n  threshold: 1\n  cache-size: 1\n");
    expect_invalid_dos("dos-detector:\n  period: 0\n  threshold: 1\n  cache-size: 1\n");
    expect_invalid_dos("dos-detector:\n  period: 1\n  threshold: 0\n  cache-size: 1\n");
    expect_invalid_dos("dos-detector:\n  period: 1\n  threshold: 1\n  cache-size: 0\n");
    expect_invalid_dos("dos-detector:\n  period: 1\n  threshold: 1\n  cache-size: 16385\n");
    expect_invalid_dos("dos-detector:\n  period: 1\n  threshold: 1\n  cache-size: 1\n  status: 200\n");
    expect_invalid_dos(
        "dos-detector:\n  period: 1\n  threshold: 1\n  cache-size: 1\n  headers:\n    Content-Length: \"0\"\n",
    );
    expect_invalid_dos("acl:\n  - action: use\n    use:\n      dos-detector: OFF\n");
    expect_invalid_dos(str(
        "acl:\n  - action: use\n    use:\n      dos-detector:\n        period: 1\n",
        "        threshold: 1\n        cache-size: 1\n      respond: 403\n",
        ));
}

fn::main() {
    check_valid_scopes_and_defaults();
    check_acl_use_dos_detector();
    check_invalid_dos_configs();
}
