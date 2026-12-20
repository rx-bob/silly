import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import cli.configuration.types;
import cli.ocsp.updater;
import tls.certificates;
import tls.ocsp;
import tls.tls;

fn::main() {
    let argv = args();
    assert(argv.len == 10);
    let cap = if argv[1] == "1" {
        1
    } else {
        2
    };
    let credentials = [
        silly_tls::Certificate {
            chain: argv[4],
            key: argv[5]
        },
        silly_tls::Certificate {
            chain: argv[6],
            key: argv[7]
        },
        silly_tls::Certificate {
            chain: argv[8],
            key: argv[9]
        },
    ];
    let bindings = [
        silly_tls::Binding {
            name: "one.test",
            certificate: 0
        },
        silly_tls::Binding {
            name: "two.test",
            certificate: 1
        },
        silly_tls::Binding {
            name: "three.test",
            certificate: 2
        },
    ];
    let context, issue = silly_tls::prepare_certificates(silly_tls::Certificates {
        credentials: credentials,
        bindings: bindings,
        default: 0,
    }, silly_tls::Policy {
        tickets: silly_tls::Tickets.Off
    });
    assert(context.handle != 0);
    let count = silly_tls::silly_tls_ocsp_context_prepare_policies(context.handle, [2, 2, 2]);
    assert(count == 3);
    var command: u8[..4096] = [];
    command.append(argv[2]);
    let settings = standalone::OcspSettings {
        command: command
    };
    var policies: standalone::OcspSettings[..8] = [settings, settings, settings];
    var stop = silly_transport::wake_pair();
    assert(stop.status == silly_transport::IoStatus.Ready);
    var builtin: u8[..4096] = [];
    let coordinator = thread_spawn(standalone::ocsp_coordinator, context.handle, count, cap,
        policies, stop.reader.fd, -1, builtin);
    for _ in 0..3000 {
        if file_exists(argv[3]) {
            break;
        }
        sleep_ms(10);
    }
    let closed = silly_transport::close(stop.writer);
    assert(closed.status == silly_transport::IoStatus.Ready);
    assert(thread_wait(coordinator));
    var owned = context;
    silly_tls::free_context(owned);
}
