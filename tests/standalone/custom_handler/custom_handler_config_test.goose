import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;
import cli.configuration.types;

fn check_parse_ok(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let result = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(result.ok);
}

fn check_parse_err(yaml: const u8[:]) {
    var cfg = standalone::Config {
    };
    let result = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(!result.ok);
    assert(result.line > 0);
    assert(result.column > 0);
    assert(result.error.len > 0);
}

fn check_valid_forms() {
    check_parse_ok(str(
        "listen: 8080\n",
        "file.custom-handler:\n",
        "  extension: .txt\n",
        "  silly.file: text/plain\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: public\n"));

    check_parse_ok(str(
        "listen: 8080\n",
        "hosts:\n",
        "  localhost:\n",
        "    file.custom-handler:\n",
        "      - extension: [.HTML, .htm]\n",
        "        silly.file: text/html\n",
        "        setenv:\n",
        "          APP_ENV: prod\n",
        "        unsetenv: [DEBUG, TRACE]\n",
        "      - extension: default\n",
        "        silly.file: application/octet-stream\n",
        "        unsetenv: LEGACY\n",
        "    paths:\n",
        "      /:\n",
        "        file.custom-handler:\n",
        "          extension: .json\n",
        "          silly.file: application/json\n",
        "          stash: on\n",
        "        file.dir: public\n"));
}

fn check_rejected_directives() {
    let base = str(
        "listen: 8080\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: public\n",
        "        file.custom-handler:\n",
        "          extension: .php\n",
        "          silly.file: text/plain\n");
    check_parse_err(str(base, "          fastcgi.connect: 127.0.0.1:9000\n"));
    check_parse_err(str(base, "          fastcgi.spawn: /usr/bin/php-cgi\n"));
    check_parse_err(str(base, "          mruby.handler: \"proc {}\"\n"));
    check_parse_err(str(base, "          proxy.reverse.url: http://127.0.0.1:8080\n"));
    check_parse_err(str(base, "          redirect: /other\n"));
    check_parse_err(str(base, "          header.set: \"X-Test: 1\"\n"));
    check_parse_err(str(base, "          file.mime.addtypes:\n            text/plain: .log\n"));
    check_parse_err(str(base, "          file.dir: other\n"));
    check_parse_err(str(base, "          file.index: [index.html]\n"));
    check_parse_err(str(base, "          file.dirlisting: ON\n"));
    check_parse_err(str(base, "          file.send-compressed: ON\n"));
    check_parse_err(str(base,
        "          file.custom-handler:\n            extension: .css\n            silly.file: text/css\n"));
}

fn check_malformed_blocks() {
    let host_head = str(
        "listen: 8080\n",
        "hosts:\n",
        "  localhost:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: public\n");

    check_parse_err(str(host_head, "        file.custom-handler: []\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: []\n          silly.file: text/plain\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: [.txt, .TXT]\n          silly.file: text/plain\n"));
    check_parse_err(str(host_head, "        file.custom-handler:\n          silly.file: text/plain\n"));
    check_parse_err(str(host_head, "        file.custom-handler:\n          extension: .txt\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: .txt\n          silly.file: invalid\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: .txt\n",
        "          silly.file: text/plain\n          setenv:\n            \"BAD=NAME\": val\n"));
    check_parse_err(str(host_head,
        "        file.custom-handler:\n          extension: .txt\n",
        "          silly.file: text/plain\n          unsetenv: \"BAD=NAME\"\n"));
}

fn::main() {
    check_valid_forms();
    check_rejected_directives();
    check_malformed_blocks();
}
