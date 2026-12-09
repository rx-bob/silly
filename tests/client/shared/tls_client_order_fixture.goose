namespace tls_client_order;

import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import client.backend_pool;
import client.transport;
import tls.provider;

fn check_tls(chain: const u8[:], key: const u8[:]) {
    var context = silly_tls::prepare(chain, key);
    assert(context.handle != 0);
    silly_tls::free_context(context);
}

fn run(mode: u8[:], chain: u8[:], key: u8[:]) {
    if mode == "validate-first" {
        assert(silly_client::valid_backend_url("http://127.0.0.1:8080/service"));
        check_tls(chain, key);
    } else if mode == "tls-first" {
        check_tls(chain, key);
    } else {
        assert(mode == "client-first");
    }
    let started = silly_client::start_client();
    assert(started.ok);
    var client = started.client;
    if mode == "client-first" {
        check_tls(chain, key);
    }
    assert(silly_client::stop_client(client).ok);
    for turn in 1000 {
        let result = silly_client::finish_client(client);
        assert(result.error == silly_client::ClientError.None);
        if result.complete {
            return;
        }
        sleep_ms(10);
    }
    abort("client shutdown timed out");
}

export fn tls_client_order_ready() -> i32 {
    return if silly_client::valid_backend_url("http://127.0.0.1:8080/service") {
        1
    } else {
        0
    };
}

fn::main() {
    let argv = args();
    assert(argv.len == 4);
    tls_client_order::run(argv[1], argv[2], argv[3]);
}
