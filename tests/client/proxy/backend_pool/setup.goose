namespace pool_wire;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import os;
import std;

import client.backend_pool;
import client.types;

struct App {
    client: silly_client::Client,
    pools: silly_client::BackendPool[9] = [silly_client::BackendPool {
        }; 9],
    pressure: silly_client::BackendPool[32] = [silly_client::BackendPool {
        }; 32],
    direct: u8[..128] = [],
}

fn setting(name: u8[:]) -> u8[>..] {
    var value: u8[>..] = [];
    env(name, value);
    assert(value.len > 0);
    return value;
}

fn add_pool(client: silly_client::Client, name: u8[:], members: const silly_client::Backend[:],
    mode: silly_client::BackendBalancer = silly_client::BackendBalancer.RoundRobin) -> silly_client::BackendPool {
    let registered = silly_client::register_backend_pool(client, name, members, mode);
    assert(registered.ok);
    return registered.pool;
}

fn caps(client: silly_client::Client, url: u8[:]) {
    let valid = silly_client::Backend {
        url: url
    };
    let invalid = silly_client::Backend {
        url: url,
        weight: 257
    };
    assert(!silly_client::register_backend_pool(client, "empty", []).ok);
    assert(!silly_client::register_backend_pool(client, "invalid", [invalid]).ok);
    let malformed = str(url, "/%zz");
    assert(!silly_client::register_backend_pool(client, "malformed", [silly_client::Backend {
            url: malformed
        }]).ok);
    let oversized: silly_client::Backend[65] = [valid; 65];
    assert(!silly_client::register_backend_pool(client, "too-many", oversized).ok);
    let limit: silly_client::Backend[64] = [silly_client::Backend {
            url: url,
            weight: 256
        }; 64];
    add_pool(client, "limit", limit);
    assert(!silly_client::register_backend_pool(client, "limit", [valid]).ok);
}

fn setup_pressure(app: App&, origin: u8[:]) {
    for index in app.pressure.len {
        let name = str("pressure-", index);
        let url = str(origin, "/pressure");
        app.pressure[index] = add_pool(app.client, name, [silly_client::Backend {
                url: url
            }]);
    }
}

fn setup(client: silly_client::Client) -> App {
    let a = setting("POOL_A");
    let b = setting("POOL_B");
    let refused = setting("POOL_REFUSED");
    let a_prefix = str(a, "/a");
    let b_prefix = str(b, "/b");
    var one = str(a, "/one");
    let two = str(a, "/two");
    let members = [silly_client::Backend {
            url: a_prefix
        }, silly_client::Backend {
            url: b_prefix,
            weight: 2
        }];
    var app = App {
        client: client
    };
    app.pools[0] = add_pool(client, "warm", members);
    app.pools[1] = add_pool(client, "cold", members);
    app.pools[2] = add_pool(client, "least", members, silly_client::BackendBalancer.LeastConn);
    app.pools[3] = add_pool(client, "fallback", [silly_client::Backend {
            url: refused
        }, members[0]]);
    app.pools[4] = add_pool(client, "one", [silly_client::Backend {
            url: one
        }]);
    app.pools[5] = add_pool(client, "two", [silly_client::Backend {
            url: two
        }]);
    let same_one = str(a, "/same-one");
    let same_two = str(a, "/same-two");
    app.pools[6] = add_pool(client, "same-authority", [silly_client::Backend {
            url: same_one
        },
        silly_client::Backend {
            url: same_two
        }]);
    let tls = setting("POOL_TLS");
    let tls_prefix = str(tls, "/secure");
    app.pools[7] = add_pool(client, "secure", [silly_client::Backend {
            url: tls_prefix
        }]);
    let bad_tls = setting("POOL_BAD_TLS");
    app.pools[8] = add_pool(client, "untrusted", [silly_client::Backend {
            url: bad_tls
        }, members[0]]);
    one[one.len - 1] = 'X';
    app.direct.append(a);
    caps(client, a_prefix);
    setup_pressure(app, a);
    return app;
}
