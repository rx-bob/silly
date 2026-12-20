import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import cli.acme.loader;
import cli.acme.loader_tokens;
import cli.config;

fn::main() {
    assert(standalone::renewal_delay_ms(90 * 86400, 31 * 86400) == 3600000);
    assert(standalone::renewal_delay_ms(90 * 86400, 30 * 86400) == 0);
    assert(standalone::renewal_delay_ms(30, 11) == 1000);
    assert(standalone::renewal_delay_ms(30, 10) == 0);
    assert(standalone::renewal_delay_ms(90000, -1) == 0);
    let argv = args();
    if argv.len == 3 && argv[1] == "--publish-tokens" {
        var public = silly::open_file_root(argv[2]);
        assert(public.ok);
        standalone::update_loader_tokens(public.root.fd, false);
        silly::close_file_root(public.root);
    } else if argv.len == 3 {
        var config = standalone::Config {
        };
        assert(standalone::load_config(argv[1], config).ok);
        assert(standalone::acme_loader_service(config, argv[2], silly_transport::Descriptor {
            fd: 0
        }));
    }
}
