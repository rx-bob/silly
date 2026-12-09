namespace pool_wire;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import.setup;
import client.backend_pool;
import client.transport;
import client.types;

fn cap_client() -> silly_client::Client {
    let started = silly_client::start_client();
    assert(started.ok);
    return started.client;
}

fn stop_and_finish(client: silly_client::Client&) {
    assert(silly_client::stop_client(client).ok);
    for turn in 1000 {
        let result = silly_client::finish_client(client);
        assert(result.error == silly_client::ClientError.None);
        if result.complete {
            return;
        }
        sleep_ms(10);
    }
    abort("pool worker did not finish");
}

fn pool_count_cap(url: u8[:]) -> silly_client::Client {
    var client = cap_client();
    let member = silly_client::Backend {
        url: url
    };
    for count in 64 {
        add_pool(client, str("pool-", count), [member]);
    }
    let rejected = silly_client::register_backend_pool(client, "sixty-five", [member]);
    assert(!rejected.ok);
    assert(rejected.error == silly_client::ClientError.Limit);
    let stale = client;
    stop_and_finish(client);
    return stale;
}

fn member_count_cap(url: u8[:], stale: silly_client::Client) {
    var client = cap_client();
    let member = silly_client::Backend {
        url: url
    };
    let stale_result = silly_client::register_backend_pool(stale, "stale", [member]);
    assert(!stale_result.ok);
    assert(stale_result.error == silly_client::ClientError.Stale);
    let group: silly_client::Backend[64] = [member; 64];
    for count in 16 {
        add_pool(client, str("members-", count), group);
    }
    let rejected = silly_client::register_backend_pool(client, "overflow", [member]);
    assert(!rejected.ok);
    assert(rejected.error == silly_client::ClientError.Limit);
    stop_and_finish(client);
}

fn byte_count_cap(origin: u8[:]) {
    var client = cap_client();
    var url: u8[>..] = str(origin, "/");
    while url.len < 4096 {
        url.push('x');
    }
    let name: u8[64] = ['n'; 64];
    let oversized: silly_client::Backend[64] = [silly_client::Backend {
            url: url
        }; 64];
    let overflow = silly_client::register_backend_pool(client, name, oversized);
    assert(!overflow.ok);
    assert(overflow.error == silly_client::ClientError.Limit);
    let exact: silly_client::Backend[64] = [silly_client::Backend {
            url: url[..4095]
        }; 64];
    add_pool(client, name, exact);
    let rejected = silly_client::register_backend_pool(client, "overflow", [silly_client::Backend {
            url: origin
        }]);
    assert(!rejected.ok);
    assert(rejected.error == silly_client::ClientError.Limit);
    stop_and_finish(client);
}

fn check_epoch_caps() {
    let origin = setting("POOL_A");
    let stale = pool_count_cap(origin);
    member_count_cap(origin, stale);
    byte_count_cap(origin);
    print("pool registration exact limits: 64 pools, 1024 members, 262144 copied bytes, first excess rejected; stale epoch rejected");
}
