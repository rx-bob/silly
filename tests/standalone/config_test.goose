import cli from "../../cmd/silly-server";
import client from "../../packages/client";
import quill from "../../vendors/quill";
import silly from "../..";

import std;

import .mime.mime_config_test;
import cli.config;
import cli.configuration.types;
import cli.configuration.unix_listener;
import cli.directives;

fn::main() {
    check_process_policy();
    check_max_connections();
    check_listen_forms();
    check_proxy_protocol();
    check_mime_directives();
    check_unix_forms();
    check_unix_validation();
    check_layered();
    check_validation();
    check_failed_replacement();
    check_privilege_policy();
    check_privilege_origins();
    var basic_config = standalone::Config {
    };
    let basic = standalone::parse_config("/site/silly.conf",
        "{\"listen\":8080,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}", basic_config);
    assert(basic.ok);
    assert(!basic_config.has_address);
    assert(basic_config.address.len == 0);
    assert(basic_config.port == 8080);
    assert(basic_config.hosts[0].name == "localhost");
    assert(basic_config.actions[0].root_path == "/site/public");
    assert(!basic_config.tls_enabled);

    let ordered_input = str("{\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}},",
        "\"listen\":{\"port\":1,\"host\":\"::1\"}}");
    var ordered_config = standalone::Config {
    };
    let ordered = standalone::parse_config("site/local.conf", ordered_input, ordered_config);
    assert(ordered.ok);
    assert(ordered_config.address == "::1");
    assert(ordered_config.port == 1);
    assert(ordered_config.actions[0].root_path == "site/public");

    var escaped_config = standalone::Config {
    };
    let escaped = standalone::parse_config("silly.conf",
        "{\"l\\u0069sten\":65535,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"p\\u0075blic\"}}}}}",
        escaped_config);
    assert(escaped.ok);
    assert(escaped_config.port == 65535);
    assert(escaped_config.actions[0].root_path == "public");

    let invalid = [
        "{}",
        "{\"listen\":1,\"l\\u0069sten\":2}",
        "{\"listen\":0,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}",
        "{\"listen\":65536,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}",
        "{\"listen\":1.5,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}",
        "{\"listen\":1,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"p\\u0000ublic\"}}}}}",
        "{\"listen\":1,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\",\"x\":1}}}}}",
        "{\"listen\":1,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\",\"file.dir\":\"other\"}}}}}",
    ];
    for input in invalid {
        var config = standalone::Config {
        };
        let result = standalone::parse_config("silly.conf", input, config);
        assert(!result.ok);
        assert(result.error.len > 0);
    }
}

fn check_privilege_policy() {
    var config = standalone::Config {
    };
    let json = "{\"user\":\"service-user\",\"capabilities\":[\"CAP_NET_BIND_SERVICE\",\"cap_net_bind_service\"],\"listen\":8080,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}";
    let result = standalone::parse_config("site.json", json, config);
    if standalone::capability_directive_supported() {
        assert(result.ok);
        assert(config.user_name == "service-user");
        assert(config.user_mark.line == 1);
        assert(config.capabilities_explicit);
        assert(config.retain_bind_service);
        assert(config.capabilities_mark.line == 1);
    } else {
        assert(!result.ok);
        assert(result.line == 1);
    }

    if standalone::capability_directive_supported() {
        let empty = str("listen: 8080\nuser: local-service\ncapabilities: []\n",
            "hosts: {localhost: {paths: {/: {file.dir: public}}}}");
        assert(standalone::parse_config("site.conf", empty, config).ok);
        assert(config.user_name == "local-service");
        assert(config.capabilities_explicit);
        assert(!config.retain_bind_service);
    }

    let bad_nul_user = str("{\"listen\":8080,\"user\":\"bad\\u0000name\",\"hosts\":",
        "{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}");
    let invalid = [
        "listen: 8080\nuser: ''\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
        "listen: 8080\nuser: {name: service}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
        "listen: 8080\ncapabilities: CAP_NET_BIND_SERVICE\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
        "listen: 8080\ncapabilities: [unsupported]\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
        "listen: 8080\ncapabilities: [1]\nhosts: {localhost: {paths: {/: {file.dir: public}}}}",
        "listen: 8080\nhosts: {localhost: {user: service, paths: {/: {file.dir: public}}}}",
        "{\"listen\":8080,\"user\":17,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}",
        bad_nul_user[..],
    ];
    for input in invalid {
        let rejected = standalone::parse_config("site.conf", input, config);
        assert(!rejected.ok);
        assert(rejected.line > 0);
        assert(config.user_name.len == 0);
        assert(!config.capabilities_explicit);
        assert(!config.retain_bind_service);
    }

    let oversized_name = str("listen: 8080\nuser: ",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "\nhosts: {localhost: {paths: {/: {file.dir: public}}}}");
    let oversized_result = standalone::parse_config("site.conf", oversized_name, config);
    assert(!oversized_result.ok);
    assert(oversized_result.line == 2);
    assert(config.user_name.len == 0);

    let valid = "listen: 8080\nuser: service\nhosts: {localhost: {paths: {/: {file.dir: public}}}}";
    assert(standalone::parse_config("site.conf", valid, config).ok);
    assert(config.user_name == "service");
    assert(!config.capabilities_explicit);
    assert(!config.retain_bind_service);
    let failed = standalone::parse_config("site.conf",
        "listen: 8080\nuser: ''\nhosts: {localhost: {paths: {/: {file.dir: public}}}}", config);
    assert(!failed.ok);
    assert(config.user_name.len == 0);
    assert(!config.capabilities_explicit);
    assert(!config.retain_bind_service);
    assert(standalone::parse_config("site.conf", valid, config).ok);
    assert(config.user_name == "service");
}

fn check_privilege_origins() {
    let alias_input = "stash:\n  account: &service daemon-user\n  rights: &rights [CAP_NET_BIND_SERVICE]\nuser: *service\ncapabilities: *rights\nlisten: 8080\nhosts: {localhost: {paths: {/: {file.dir: public}}}}";
    var config = standalone::Config {
    };
    let alias_result = standalone::parse_config("site.conf", alias_input, config);
    if standalone::capability_directive_supported() {
        assert(alias_result.ok);
        assert(config.user_name == "daemon-user");
        assert(config.user_mark.line == 2);
        assert(config.capabilities_mark.line == 3);
        assert(config.sources[config.user_mark.source].path == "site.conf");
        assert(config.sources[config.capabilities_mark.source].path == "site.conf");
    } else {
        assert(!alias_result.ok);
        assert(alias_result.line == 3);
    }

    let suffix = str(time_ns());
    let user_path = str("/tmp/silly-policy-user-", suffix);
    let caps_path = str("/tmp/silly-policy-caps-", suffix);
    assert(write_file(user_path, "included-user\n"));
    assert(write_file(caps_path, "[]\n"));
    let included = str("user: !file ", user_path, "\ncapabilities: !file ", caps_path,
        "\nlisten: 8080\nhosts: {localhost: {paths: {/: {file.dir: public}}}}");
    let included_result = standalone::parse_config("site.conf", included, config);
    if standalone::capability_directive_supported() {
        assert(included_result.ok);
        assert(config.user_name == "included-user");
        assert(config.sources[config.user_mark.source].path == user_path);
        assert(config.sources[config.capabilities_mark.source].path == caps_path);
    } else {
        assert(!included_result.ok);
        assert(included_result.source == caps_path);
        assert(included_result.line == 1);
    }
    assert(delete_file(user_path));
    assert(delete_file(caps_path));
}

fn check_max_connections() {
    let suffix = "\nhosts: {one.test: {paths: {/: {file.dir: public}}}}";
    for value in["1", "8", "16", "1022"] {
        var config = standalone::Config {
        };
        let input = str("listen: 8080\nmax-connections: ", value, suffix);
        assert(standalone::parse_config("site.conf", input, config).ok);
        var expected: i64 = 0;
        if value == "1" {
            expected = 1;
        } else if value == "8" {
            expected = 8;
        } else if value == "16" {
            expected = 16;
        } else {
            expected = 1022;
        }
        assert(config.max_connections == expected);
    }
    var omitted = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", str("listen: 8080", suffix), omitted).ok);
    assert(omitted.max_connections == 16);
    let invalid = [
        "0",
        "-1",
        "+1",
        "1.5",
        "1tail",
        "1023",
        "9223372036854775807",
        "''",
        "[]",
        "{value: 1}",
    ];
    for value in invalid {
        var config = standalone::Config {
        };
        let input = str("listen: 8080\nmax-connections: ", value, suffix);
        let result = standalone::parse_config("site.conf", input, config);
        assert(!result.ok);
        assert(result.line == 2);
        assert(config.hosts.len == 0);
    }
    var quoted_json = standalone::Config {
    };
    let json = str("{\"listen\":8080,\"max-connections\":\"8\",\"hosts\":{",
        "\"one.test\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}");
    assert(!standalone::parse_config("site.json", json, quoted_json).ok);
    for input in[
        "listen: 8080\nhosts: {one.test: {max-connections: 8, paths: {/: {file.dir: public}}}}",
        "listen: 8080\nmax-connections: {value: 8}\nhosts: {one.test: {paths: {/: {file.dir: public}}}}",
    ] {
        var config = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", input, config).ok);
    }
}

fn check_layered() {
    let input = "hosts: {one.test: {paths: {/assets: [{file.dir: first}, {file.dir: second}]}, file.dirlisting: OFF}, two.test: {paths: {/: {file.dir: third}}}}\nfile.dirlisting: ON\nlisten: 8080\n";
    var config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", input, config).ok);
    assert(config.hosts.len == 2);
    assert(config.paths.len == 2);
    assert(config.actions.len == 3);
    assert(config.actions[0].root_path == "first");
    assert(config.actions[1].root_path == "second");
    assert(config.actions[0].directory_policy == silly::DirectoryPolicy.Reject);
    assert(config.actions[2].directory_policy == silly::DirectoryPolicy.List);
}

fn check_validation() {
    let wrong_scope = str("listen: 8080\nfile.custom-handler: {extension: .note, file.dir: a}\n",
        "hosts: {one.test: {paths: {/: {file.dir: a}}}}");
    let invalid = [
        "listen: 8080\nhosts: {one.test: {paths: {/: {file.dir: a, file.custom-handler: {extension: .note}}}}}",
        "listen: 8080\nfile.custom-handler: {extension: [.note, .NOTE], silly.file: text/plain}\nhosts: {one.test: {paths: {/: {file.dir: a}}}}",
        wrong_scope[..],
        "listen: 8080\nfile.custom-handler: {extension: .note, silly.file: invalid}\nhosts: {one.test: {paths: {/: {file.dir: a}}}}",
        "listen: 8080\nhosts: {one.test: {listen: 8081, paths: {/: {file.dir: a}}}}",
    ];
    for input in invalid {
        var config = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", input, config).ok);
        assert(config.actions.len == 0);
        assert(config.paths.len == 0);
        assert(config.hosts.len == 0);
    }
    var host_listeners = standalone::Config {
    };
    assert(standalone::parse_config("site.conf",
        str("hosts: {one.test: {listen: 8080, paths: {/: {file.dir: a}}}, ",
        "two.test: {listen: 8080, paths: {/: {file.dir: b}}}}"),
        host_listeners).ok);
    assert(host_listeners.port == 8080);
}

fn check_failed_replacement() {
    var config = standalone::Config {
    };
    let input = "listen: 8080\nhosts: {one.test: {paths: {/: {file.dir: a}}}}";
    assert(standalone::parse_config("site.conf", input, config).ok);
    assert(config.actions.len == 1);
    assert(!standalone::load_config("", config).ok);
    assert(config.actions.len == 0);
    assert(config.paths.len == 0);
    assert(config.hosts.len == 0);
    assert(config.extensions.len == 0);
    assert(config.sources.len == 0);
}

fn check_listen_forms() {
    let suffix = "\nhosts: {one.test: {paths: {/: {file.dir: public}}}}";
    let label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let long = str(label, ".", label, ".", label, ".", label);
    assert(long.len == 255);
    for host in["localhost", "Example.TEST.", "::1", "127.0.0.1", long[..]] {
        var config = standalone::Config {
        };
        let input = str("listen: {host: '", host, "', port: 8080}", suffix);
        let result = standalone::parse_config("site.conf", input, config);
        assert(result.ok);
        assert(config.has_address);
        assert(config.address == host);
    }
    for host in["", "a..b", "bad host", "-name", "999.1.1.1", str(long, ".")[..]] {
        var config = standalone::Config {
        };
        let input = str("listen: {host: '", host, "', port: 8080}", suffix);
        let result = standalone::parse_config("site.conf", input, config);
        assert(!result.ok);
        assert(result.line > 0);
        assert(!config.has_listener);
        assert(config.address.len == 0);
    }
    var config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", str("listen: {port: 8080}", suffix), config).ok);
    assert(config.has_listener);
    assert(!config.has_address);
    assert(standalone::parse_config("site.conf",
        "hosts: {one.test: {listen: 8080, paths: {/: {file.dir: a}}}, two.test: {listen: {port: 8080}, paths: {/: {file.dir: b}}}}", config).ok);
}

fn check_unix_forms() {
    var config = standalone::Config {
    };
    let suffix = "\nhosts: {one.test: {paths: {/: {file.dir: public}}}}";
    let common = str("listen:\n  type: unix\n  port: run/http.sock\n  permission: 660", suffix);
    assert(standalone::parse_config("config/site.conf", common, config).ok);
    assert(config.listen_kind == standalone::ListenKind.Unix);
    assert(config.unix_path == "run/http.sock");
    assert(config.unix_permission == 432);
    assert(config.unix_path_mark.line == 3);
    assert(config.unix_permission_mark.line == 4);
    assert(config.actions[0].root_path == "config/public");
    let json = str("{\"listen\":{\"type\":\"unix\",\"port\":\"run.sock\",\"permission\":600,",
        "\"owner\":\"any-user\",\"group\":\"any-group\"},\"hosts\":{\"one.test\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}");
    assert(standalone::parse_config("site.conf", json, config).ok);
    assert(config.unix_owner == "any-user");
    assert(config.unix_group == "any-group");
    assert(config.unix_permission == 384);
    let hosts = str("hosts: {one.test: {listen: {type: unix, port: x, permission: '0660'}, ",
        "paths: {/: {file.dir: a}}}, two.test: {listen: {type: unix, port: x, permission: 660}, ",
        "paths: {/: {file.dir: b}}}}");
    assert(standalone::parse_config("site.conf", hosts, config).ok);
    let alias = str("stash: &opts {type: unix, port: test.sock, owner: unknown-local, permission: 000}\n",
        "listen: *opts", suffix);
    assert(standalone::parse_config("site.conf", alias, config).ok);
    assert(config.unix_permission == 0);
    assert(config.unix_owner == "unknown-local");
    assert(config.unix_group.len == 0);
    var path: u8[>..] = [];
    path.resize(silly_transport::silly_unix_path_limit(), 'a');
    let boundary = str("listen: {type: unix, port: ", path, "}", suffix);
    assert(standalone::parse_config("site.conf", boundary, config).ok);
    assert(config.unix_path == path);
    assert(config.unix_permission == -1);
    let utf8_boundary = str("listen: {type: unix, port: ", path[..path.len - 2], "é}", suffix);
    assert(standalone::parse_config("site.conf", utf8_boundary, config).ok);
    let too_long = str("listen: {type: unix, port: ", path[..path.len - 1], "é}", suffix);
    assert(!standalone::parse_config("site.conf", too_long, config).ok);
    assert(!config.has_listener);
    assert(config.unix_path.len == 0);
    assert(standalone::parse_config("site.conf", str("listen: {type: tcp, port: 8080}", suffix), config).ok);
    assert(config.listen_kind == standalone::ListenKind.Tcp);
    assert(config.port == 8080);
}

fn check_unix_validation() {
    let suffix = "\nhosts: {one.test: {paths: {/: {file.dir: public}}}}";
    for fields in["port: ''", "port: /", "port: run/", "port: run/.", "port: run/..", "port: 'x', owner: ''",
        "port: x, group: staff", "port: x, owner: me, group: []", "port: x, host: localhost",
        "port: x, permission: -1", "port: x, permission: +7", "port: x, permission: 680",
        "port: x, permission: '600a'", "port: x, permission: 1000", "port: x, permission: []",
        "port: \"x\\u0000y\""] {
            var config = standalone::Config {
            };
            let input = str("listen: {type: unix, ", fields, "}", suffix);
            let result = standalone::parse_config("site.conf", input, config);
            assert(!result.ok);
            assert(result.line == 1);
            assert(!config.has_listener);
        }
    for value in["{type: pipe, port: x}", "{type: [], port: 1}", "{type: tcp, port: 8080, permission: 660}"] {
        var config = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", str("listen: ", value, suffix), config).ok);
    }
    for value in["{type: unix, port: y}", "{type: unix, port: x, permission: 000}", "{type: unix, port: x, owner: me}",
        "{type: unix, port: x, ssl: {certificate-file: cert, key-file: key}}", "8080"] {
            var config = standalone::Config {
            };
            let input = str("listen: {type: unix, port: x}\nhosts: {one.test: {listen: ", value,
                ", paths: {/: {file.dir: public}}}}");
            assert(!standalone::parse_config("site.conf", input, config).ok);
            assert(config.unix_path.len == 0);
        }
}

fn check_process_policy() {
    var config = standalone::Config {
    };
    let base = "listen: 8080\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n";
    assert(standalone::parse_config("/site/silly.conf", base, config).ok);
    assert(config.pid_path.len == 0);
    assert(config.crash_path.len == 0);
    assert(!config.crash_wait);
    let custom = str(base, "pid-file: run/worker.pid\ncrash-handler: tool with spaces\n",
        "crash-handler.wait-pipe-close: oN\n");
    assert(standalone::parse_config("/site/silly.conf", custom, config).ok);
    assert(config.pid_path == "run/worker.pid");
    assert(config.crash_path == "/site/tool with spaces");
    assert(config.crash_wait);
    assert(config.pid_mark.line == 3);
    assert(config.crash_mark.line == 4);
    assert(config.crash_wait_mark.line == 5);
    for invalid in["pid-file: ''", "crash-handler: {}", "crash-handler: ''",
        "crash-handler.wait-pipe-close: yes", "crash-handler.wait-pipe-close: []",
        "pid-file: \"bad\\0path\""] {
            var invalid_config = standalone::Config {
            };
            let result = standalone::parse_config("site.conf", str(base, invalid, "\n"), invalid_config);
            assert(!result.ok);
            assert(result.line == 3);
        }
    let nested = "listen: 8080\nhosts: {localhost: {pid-file: worker.pid, paths: {/: {file.dir: public}}}}";
    assert(!standalone::parse_config("site.conf", nested, config).ok);
    let include = str("/tmp/silly-crash-policy-", time_ns());
    assert(write_file(include, "annotator\n"));
    assert(standalone::parse_config("site.conf", str(base, "crash-handler: !file ", include, "\n"), config).ok);
    assert(config.crash_path == "/tmp/annotator");
    assert(config.sources[config.crash_mark.source].path == include);
    assert(delete_file(include));
}

fn check_proxy_protocol() {
    var default_cfg = standalone::Config {
    };
    assert(standalone::parse_config("site.conf",
        "listen: {port: 8080}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n", default_cfg).ok);
    assert(!default_cfg.proxy_protocol);

    var on_cfg = standalone::Config {
    };
    assert(standalone::parse_config("site.conf",
        "listen: {port: 8080, proxy-protocol: oN}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n",
        on_cfg).ok);
    assert(on_cfg.proxy_protocol);

    var off_cfg = standalone::Config {
    };
    assert(standalone::parse_config("site.conf",
        "listen: {port: 8080, proxy-protocol: Off}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n",
        off_cfg).ok);
    assert(!off_cfg.proxy_protocol);

    var unix_on = standalone::Config {
    };
    assert(standalone::parse_config("site.conf",
        "listen: {type: unix, port: /tmp/silly-pp.sock, proxy-protocol: ON}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n",
        unix_on).ok);
    assert(unix_on.proxy_protocol);

    for bad in["yes", "true", "1", "[]", "{}"] {
        var bad_cfg = standalone::Config {
        };
        let input = str("listen: {port: 8080, proxy-protocol: ", bad,
            "}\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n");
        assert(!standalone::parse_config("site.conf", input, bad_cfg).ok);
    }

    var mismatch_cfg = standalone::Config {
    };
    let mismatch = "hosts:\n  a:\n    listen: {port: 8080, proxy-protocol: ON}\n    paths: {/: {file.dir: public}}\n  b:\n    listen: {port: 8080, proxy-protocol: OFF}\n    paths: {/: {file.dir: public}}\n";
    assert(!standalone::parse_config("site.conf", mismatch, mismatch_cfg).ok);

    // Compression directives: Global, Host, Path parsing, inheritance, and last-declared-wins
    var comp_cfg = standalone::Config {
    };
    let comp_yaml = "listen: 8080\ncompress: ON\ncompress-minimum-size: 256\nhosts:\n  app.local:\n    compress:\n      gzip: 6\n      brotli: 4\n      zstd: OFF\n    paths:\n      /raw:\n        compress: OFF\n        file.dir: public\n      /small:\n        compress-minimum-size: 2048\n        gzip: ON\n        file.dir: public\n      /inherited:\n        file.dir: public\n";
    assert(standalone::parse_config("site.conf", comp_yaml, comp_cfg).ok);
    assert(comp_cfg.compression_declared);
    assert(comp_cfg.min_size_declared);
    assert(comp_cfg.compression.enabled && comp_cfg.compression.gzip && comp_cfg.compression.brotli && comp_cfg.compression.zstd);
    assert(comp_cfg.compression.gzip_quality == 1 && comp_cfg.compression.brotli_quality == 1 && comp_cfg.compression.zstd_quality == 3);
    assert(comp_cfg.compression.min_size == 256);

    assert(comp_cfg.hosts.len == 1);
    assert(comp_cfg.hosts[0].compression_declared && !comp_cfg.hosts[0].min_size_declared);
    assert(comp_cfg.hosts[0].compression.enabled && comp_cfg.hosts[0].compression.gzip && comp_cfg.hosts[0].compression.brotli && !comp_cfg.hosts[0].compression.zstd);
    assert(comp_cfg.hosts[0].compression.gzip_quality == 6 && comp_cfg.hosts[0].compression.brotli_quality == 4);
    assert(comp_cfg.hosts[0].compression.min_size == 256);

    assert(comp_cfg.paths.len == 3);
    // /raw: compress: OFF
    assert(comp_cfg.paths[0].compression_declared && !comp_cfg.paths[0].min_size_declared);
    assert(!comp_cfg.paths[0].compression.enabled && comp_cfg.paths[0].compression.min_size == 256);
    // /small: compress-minimum-size: 2048, gzip: ON
    assert(comp_cfg.paths[1].compression_declared && comp_cfg.paths[1].min_size_declared);
    assert(comp_cfg.paths[1].compression.enabled && comp_cfg.paths[1].compression.gzip && !comp_cfg.paths[1].compression.brotli && !comp_cfg.paths[1].compression.zstd);
    assert(comp_cfg.paths[1].compression.min_size == 2048);
    // /inherited: inherits host compression
    assert(!comp_cfg.paths[2].compression_declared && !comp_cfg.paths[2].min_size_declared);
    assert(comp_cfg.paths[2].compression.enabled && comp_cfg.paths[2].compression.gzip && comp_cfg.paths[2].compression.brotli && !comp_cfg.paths[2].compression.zstd);
    assert(comp_cfg.paths[2].compression.gzip_quality == 6 && comp_cfg.paths[2].compression.brotli_quality == 4);

    // Invalid compression configs
    for bad_comp in[
        "listen: 8080\ncompress: {gzip: 10}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {brotli: 12}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {zstd: 0}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {zstd: 23}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {deflate: ON}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress-minimum-size: -1\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress-minimum-size: abc\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: [gzip]\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ngzip: 6\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
    ] {
        var bad_comp_cfg = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", bad_comp, bad_comp_cfg).ok);
    }
}
