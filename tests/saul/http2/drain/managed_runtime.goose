import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quic from "../../../../packages/quic";
import quill from "../../../../vendors/quill";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import cli.activation;
import cli.prepare;
import cli.site;
import cli.worker;

fn::main() {
    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var prepared = standalone::PreparedSite {
    };
    let plan, result = standalone::prepare_site("silly.conf", prepared, router, true);
    assert(result.ok);
    var activation = standalone::SiteActivation {
        ready: true,
        ..
    };
    activation.listeners.push(silly_transport::Descriptor {
            fd: 4
        });
    var control = silly_transport::Descriptor {
        fd: 3
    };
    var running = silly::start_file_executor(prepared.executor_options);
    assert(running.ok);
    for i in prepared.app.mounts.len {
        prepared.app.mounts[i].executor = running.executor;
    }
    var options = standalone::site_options(prepared);
    options.protocols = silly::ListenerProtocols.Http1AndHttp2 {
    };
    let served = silly::run_controlled_stream_server_set<standalone::Route, standalone::SiteApp, silly::StaticTransfer>(
        options, activation.listeners, control, true, plan, prepared.app,
        standalone::handle_site, silly::static_file_step, standalone::site_lifecycle);
    assert(served.ok);
    assert(standalone::finish_executor(running.executor));
    assert(standalone::close_prepared_site(prepared));
}
