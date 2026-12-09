import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import cli.backends.resources;
import cli.config;
import cli.configuration.types;
import cli.prepare;
import cli.site;
import client.transport;

fn::main() {
    var config = standalone::Config {
    };
    var prepared = standalone::PreparedSite {
    };
    let unrelated = silly_client::start_client();
    assert(unrelated.ok);
    assert(standalone::start_proxy_client(prepared));
    assert(prepared.app.client.epoch == 0);
    assert(prepared.app.pools.len == 0);
    assert(standalone::backend_descriptor_count(config) == 0);
    config.proxy_actions = 1;
    assert(standalone::backend_descriptor_count(config) == 20);
    prepared.proxy_actions = 1;
    assert(!standalone::start_proxy_client(prepared));
    assert(prepared.app.client.epoch == 0);
    var app = standalone::SiteApp {
    };
    app.client = unrelated.client;
    assert(standalone::finish_proxy_client(app));

    let url = "http://127.0.0.1:1";
    prepared.backend_bytes.append(url);
    prepared.backend_members.push(standalone::BackendMemberConfig {
            start: 0,
            length: url.len,
            weight: 1
        });
    var pool = standalone::BackendPoolConfig {
        count: 1,
        ..
    };
    pool.name.append("api");
    prepared.backend_pools.push(pool);
    prepared.backend_pools.push(pool);
    assert(!standalone::start_proxy_client(prepared));
    assert(prepared.app.client.epoch == 0);
    assert(prepared.app.pools.len == 0);
    prepared.backend_pools.clear();
    prepared.backend_pools.push(pool);
    assert(standalone::start_proxy_client(prepared));
    assert(prepared.app.client.epoch != 0);
    assert(prepared.app.pools.len == 1);
    assert(standalone::finish_proxy_client(prepared.app));
}
