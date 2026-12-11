namespace standalone;

import client from "../../../packages/client";

import os;

import client.backend_pool;
import client.transport;
import client.types;
import config;
import configuration.types;
import prepare;
import site;

fn backend_descriptor_count(backend: Config&) -> i64 {
    if backend.proxy_actions == 0 {
        return 0;
    }
    let options = silly_client::ClientOptions {
    };
    return 4 + 4 * options.concurrency_max;
}

fn prepare_proxy_routes(prepared: PreparedSite&, config: Config&) {
    prepared.app.emit_via_header = config.emit_via_header;
    prepared.app.emit_x_forwarded_headers = config.emit_x_forwarded_headers;
    prepared.app.preserve_x_forwarded_proto = config.preserve_x_forwarded_proto;
    var mount: i64 = 0;
    for path in config.paths {
        let start = path.action_start;
        let end = start + path.action_count;
        var last_proxy: i64 = -1;
        for index in start..end {
            if config.actions[index].pool >= 0 {
                last_proxy = index;
            }
        }
        for index in start..end {
            let pool = config.actions[index].pool;
            prepared.site_actions.push(SiteAction {
                    mount: mount,
                    pool: pool,
                    proxy_fallback: index < last_proxy,
                    keepalive_timeout_ms: config.actions[index].keepalive_timeout_ms,
                    forward_close_connection: config.actions[index].forward_close_connection,
                    proxy_protocol: config.actions[index].proxy_protocol,
                });
            if pool < 0 {
                mount += 1;
            }
        }
    }
}

fn finish_proxy_client(app: SiteApp&) -> bool {
    if app.client.epoch == 0 {
        return true;
    }
    if !silly_client::stop_client(app.client).ok {
        return false;
    }
    var finished = silly_client::finish_client(app.client);
    while !finished.complete && finished.error == silly_client::ClientError.None {
        sleep_ms(1);
        finished = silly_client::finish_client(app.client);
    }
    if finished.complete {
        app.pools.clear();
    }
    return finished.complete;
}

fn start_proxy_client(prepared: PreparedSite&) -> bool {
    if prepared.proxy_actions == 0 {
        return true;
    }
    let started = silly_client::start_client();
    if !started.ok {
        return false;
    }
    prepared.app.client = started.client;
    prepared.app.actions = prepared.site_actions[..];
    for pool in prepared.backend_pools {
        var members: silly_client::Backend[..64] = [];
        for index in pool.first..pool.first + pool.count {
            let member = prepared.backend_members[index];
            members.push(silly_client::Backend {
                    url: prepared.backend_bytes[member.start..member.start + member.length],
                    weight: member.weight,
                });
        }
        let balancer = if pool.least {
            silly_client::BackendBalancer.LeastConn
        } else {
            silly_client::BackendBalancer.RoundRobin
        };
        let registered = silly_client::register_backend_pool(prepared.app.client, pool.name, members, balancer);
        if !registered.ok {
            finish_proxy_client(prepared.app);
            return false;
        }
        prepared.app.pools.push(registered.pool);
    }
    return true;
}
