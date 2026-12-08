import cli from "../../cmd/silly-server";
import quill from "../../vendors/quill";
import silly from "../..";

import std;

import cli.config;

fn::main() {
    check_listen_forms();
    check_layered();
    check_validation();
    check_failed_replacement();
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
