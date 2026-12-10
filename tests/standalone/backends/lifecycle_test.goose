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

fn test_compiled_route_policy() {
    let default_settings = standalone::Settings {
    };
    let default_action = standalone::ActionConfig {
    };
    let default_site_action = standalone::SiteAction {
    };
    assert(default_settings.keepalive_timeout_ms == 2000);
    assert(!default_settings.forward_close_connection);
    assert(default_action.keepalive_timeout_ms == 2000);
    assert(!default_action.forward_close_connection);
    assert(default_site_action.keepalive_timeout_ms == 2000);
    assert(!default_site_action.forward_close_connection);

    var config = standalone::Config {
    };
    config.paths.push(standalone::PathConfig {
            action_start: 0,
            action_count: 3,
        });
    config.actions.push(standalone::ActionConfig {
            pool: -1,
            keepalive_timeout_ms: 0,
            forward_close_connection: false,
        });
    config.actions.push(standalone::ActionConfig {
            pool: 0,
            keepalive_timeout_ms: 25,
            forward_close_connection: true,
        });
    config.actions.push(standalone::ActionConfig {
            pool: 1,
            keepalive_timeout_ms: 400,
            forward_close_connection: false,
        });
    var routes = standalone::PreparedSite {
    };
    standalone::prepare_proxy_routes(routes, config);
    assert(routes.site_actions.len == 3);
    assert(routes.site_actions[0].mount == 0);
    assert(routes.site_actions[0].proxy_fallback);
    assert(routes.site_actions[0].keepalive_timeout_ms == 0);
    assert(!routes.site_actions[0].forward_close_connection);
    assert(routes.site_actions[1].pool == 0);
    assert(routes.site_actions[1].proxy_fallback);
    assert(routes.site_actions[1].keepalive_timeout_ms == 25);
    assert(routes.site_actions[1].forward_close_connection);
    assert(routes.site_actions[2].pool == 1);
    assert(!routes.site_actions[2].proxy_fallback);
    assert(routes.site_actions[2].keepalive_timeout_ms == 400);
    assert(!routes.site_actions[2].forward_close_connection);
}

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

    test_compiled_route_policy();
}
