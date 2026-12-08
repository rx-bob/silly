import cli from "../../cmd/silly-server";
import quill from "../../vendors/quill";
import silly from "../..";

import std;

import cli.config;

fn::main() {
    let basic = standalone::parse_config("/site/silly.conf",
        "{\"listen\":8080,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}}}");
    assert(basic.ok);
    assert(basic.config.address == "127.0.0.1");
    assert(basic.config.port == 8080);
    assert(basic.config.host == "localhost");
    assert(basic.config.root_path == "/site/public");
    assert(!basic.config.tls_enabled);

    let ordered_input = str("{\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"public\"}}}},",
        "\"listen\":{\"port\":1,\"host\":\"::1\"}}");
    let ordered = standalone::parse_config("site/local.conf", ordered_input);
    assert(ordered.ok);
    assert(ordered.config.address == "::1");
    assert(ordered.config.port == 1);
    assert(ordered.config.root_path == "site/public");

    let escaped = standalone::parse_config("silly.conf",
        "{\"l\\u0069sten\":65535,\"hosts\":{\"localhost\":{\"paths\":{\"/\":{\"file.dir\":\"p\\u0075blic\"}}}}}");
    assert(escaped.ok);
    assert(escaped.config.port == 65535);
    assert(escaped.config.root_path == "public");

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
        let result = standalone::parse_config("silly.conf", input);
        assert(!result.ok);
        assert(result.error.len > 0);
    }
}
