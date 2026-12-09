namespace ticket_activity;

import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import cli.ticket_file;
import tls.shared_tickets;
import tls.tls;

extern fn ticket_activity_new(context: i64, fault: i64) -> i64;

extern fn ticket_activity_free(probe: i64);

extern fn ticket_activity_read(probe: i64, counts: i64[:]) -> i64;

fn handler(probe: i64, context: silly::Context<silly::NoState, silly::NoStream> & ) {
    assert(silly::begin_response(context.response, 200) == silly::ResponseError.None);
    if context.request.target == "/metrics" {
        var counts: i64[8] = [0; 8];
        assert(ticket_activity_read(probe, counts) == 1);
        let body = str(counts[0], " ", counts[1], " ", counts[2], " ", counts[3], " ",
            counts[4], " ", counts[5], " ", counts[6], " ", counts[7]);
        assert(silly::append_body(context.response, body) == silly::ResponseError.None);
    } else {
        assert(silly::append_body(context.response, "hello") == silly::ResponseError.None);
    }
    assert(silly::prepare_response(context.response) == silly::ResponseError.None);
}

fn parse_port(text: u8[:]) -> i32 {
    var result: i32 = 0;
    for digit in text {
        assert(digit >= '0');
        assert(digit <= '9');
        result = result * 10 + digit - '0';
    }
    return result;
}

fn fault_mode(mode: const u8[:]) -> i64 {
    if mode == "scope-failure" {
        return 1;
    }
    if mode == "clock-failure" {
        return 2;
    }
    if mode == "clock-generation-failure" {
        return 3;
    }
    return 0;
}

fn::main() {
    let argv = args();
    assert(argv.len == 6);
    let mode = argv[4];
    let tickets: silly_tls::Tickets = if mode == "off" {
        silly_tls::Tickets.Off
    } else {
        silly_tls::Tickets.Internal {
            lifetime_seconds: if mode == "rotation" {
                4
            } else {
                3600
            },
        }
    };
    var context = silly_tls::Context {
    };
    if mode != "plain" {
        let prepared, error = silly_tls::prepare_with_policy(argv[1], argv[2], silly_tls::Policy {
                tickets: tickets,
                max_tickets: 1,
            });
        context = prepared;
        assert(context.handle != 0);
        assert(error.field == silly_tls::PolicyField.None);
    }
    var owner: i64 = 0;
    if mode == "file" {
        owner = silly_tls::silly_tls_ticket_shared_new(3600);
        let stage = standalone::load_ticket_file(argv[5]);
        assert(owner != 0);
        assert(stage != 0);
        assert(silly_tls::silly_tls_ticket_shared_file(owner, stage) == 1);
        silly_tls::silly_tls_ticket_file_set_free(stage);
        assert(silly_tls::silly_tls_ticket_attach_shared(context.handle,
            silly_tls::silly_tls_ticket_shared_fd(owner), "activity fixture") == 1);
    }
    let probe = ticket_activity::ticket_activity_new(context.handle, ticket_activity::fault_mode(mode));
    assert(probe != 0);
    let port = ticket_activity::parse_port(argv[3]);
    let options = silly::ServerOptions {
        tls_provider: if mode == "plain" {
            0
        } else {
            silly_tls::dispatch()
        },
        tls_context: context.handle,
        port: port,
        ..
    };
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var state = silly::NoState {
    };
    fn serve(state: silly::NoState&, context: silly::Context<silly::NoState, silly::NoStream> & ) {
        ticket_activity::handler(probe, context);
    }
    let result = silly::run_server_state(options, listener.descriptor, wake.reader, state, serve);
    silly_transport::close(wake.writer);
    ticket_activity::ticket_activity_free(probe);
    silly_tls::free_context(context);
    if owner != 0 {
        silly_tls::silly_tls_ticket_shared_free(owner);
    }
    assert(result.ok);
}
