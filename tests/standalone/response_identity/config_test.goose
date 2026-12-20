import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import cli.config;
import cli.configuration.types;
import cli.directives;
import cli.prepare;

fn::main() {
    check_response_identity();
    check_worker_identity();
    check_layered_identity();
}

fn check_response_identity() {
    var config = standalone::Config {
    };
    let base = "listen: 8080\nhosts: {localhost: {paths: {/: {file.dir: public}}}}\n";
    assert(standalone::parse_config("site.conf", base, config).ok);
    assert(!config.response_name_explicit);
    assert(config.response_name.len == 0);
    assert(config.response_name_mode == silly::ServerNameMode.On);
    assert(config.emit_missing_proxy_date);
    var prepared = standalone::PreparedSite {
    };
    standalone::prepare_settings(prepared, config);
    assert(prepared.response_identity.name == str("silly/", standalone::RELEASE_VERSION));
    assert(prepared.response_identity.mode == silly::ServerNameMode.On);
    assert(prepared.response_identity.emit_missing_proxy_date);

    let on = str(base, "send-server-name: oN\nserver-name: example-edge\n",
        "proxy.emit-missing-date-header: oFf\n");
    assert(standalone::parse_config("site.conf", on, config).ok);
    assert(config.response_name_explicit);
    assert(config.response_name == "example-edge");
    assert(config.response_name_mode == silly::ServerNameMode.On);
    assert(!config.emit_missing_proxy_date);
    assert(config.response_name_mark.line == 4);
    assert(config.response_name_mode_mark.line == 3);
    assert(config.emit_missing_proxy_date_mark.line == 5);

    let reversed = str(base, "server-name: example-edge\nsend-server-name: PRESERVE\n",
        "proxy.emit-missing-date-header: ON\n");
    assert(standalone::parse_config("site.conf", reversed, config).ok);
    assert(config.response_name == "example-edge");
    assert(config.response_name_mode == silly::ServerNameMode.Preserve);
    assert(config.emit_missing_proxy_date);

    assert(standalone::parse_config("site.conf", str(base, "server-name: ''\n"), config).ok);
    assert(config.response_name_explicit);
    assert(config.response_name.len == 0);
    assert(standalone::parse_config("site.conf", str(base, "send-server-name: OFF\n"), config).ok);
    assert(config.response_name_mode == silly::ServerNameMode.Off);

    let invalid = [
        "server-name: {}",
        "server-name: \"bad\\0name\"",
        "server-name: \"bad\\nname\"",
        "send-server-name: yes",
        "send-server-name: []",
        "proxy.emit-missing-date-header: preserve",
    ];
    for directive in invalid {
        let result = standalone::parse_config("site.conf", str(base, directive, "\n"), config);
        assert(!result.ok);
        assert(result.line == 3);
    }
    assert(standalone::directive_allowed("server-name", standalone::DirectiveScope.Global,
        standalone::YamlKind.Scalar));
    assert(standalone::directive_allowed("send-server-name", standalone::DirectiveScope.Global,
        standalone::YamlKind.Scalar));
    assert(standalone::directive_allowed("proxy.emit-missing-date-header", standalone::DirectiveScope.Global,
        standalone::YamlKind.Scalar));
}

fn check_worker_identity() {
    let policy = silly::ResponseIdentityOptions {
        name: "custom-edge",
        mode: silly::ServerNameMode.Preserve,
        emit_missing_proxy_date: false,
    };
    let server = silly::ServerOptions {
        response_identity: policy,
    };
    let worker = silly::worker_options(server);
    let converted = silly::worker_server_options(worker);
    assert(converted.response_identity.name == "custom-edge");
    assert(converted.response_identity.mode == silly::ServerNameMode.Preserve);
    assert(!converted.response_identity.emit_missing_proxy_date);
    var bad = silly::ServerOptions {
    };
    bad.response_identity.name = "bad\nname";
    assert(!silly::valid_server_options(bad));
}

fn check_layered_identity() {
    var config = standalone::Config {
    };
    let host_scoped = "listen: 8080\nhosts: {localhost: {server-name: scoped, paths: {/: {file.dir: public}}}}\n";
    let path_scoped = "listen: 8080\nhosts: {localhost: {paths: {/: {file.dir: public, send-server-name: OFF}}}}\n";
    let invalid_host = standalone::parse_config("site.conf", host_scoped, config);
    assert(!invalid_host.ok);
    assert(invalid_host.line == 2);
    let invalid_path = standalone::parse_config("site.conf", path_scoped, config);
    assert(!invalid_path.ok);
    assert(invalid_path.line == 2);
    let include = str("/tmp/silly-response-identity-", time_ns());
    assert(write_file(include, "included-edge\n"));
    defer delete_file(include);
    let layered = str("stash: &mode preserve\nlisten: 8080\n",
        "hosts: {localhost: {paths: {/: {file.dir: public}}}}\n",
        "send-server-name: *mode\nserver-name: !file ", include, "\n");
    assert(standalone::parse_config("site.conf", layered, config).ok);
    assert(config.response_name == "included-edge");
    assert(config.response_name_mode == silly::ServerNameMode.Preserve);
    assert(config.sources[config.response_name_mark.source].path == include);
}
