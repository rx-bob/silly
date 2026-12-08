namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import cli;
import directives;
import prepare;
import report;
import site;
import worker;

fn::main() {
    let argv = args();
    let invocation = standalone::parse_invocation(argv[1..]);
    if invocation.error.len > 0 {
        write_stderr(str("silly-server: ", invocation.error, "\n"));
        exit(1);
    }
    match invocation.report {
        Help => {
            standalone::help();
            return;
        },
        Version => {
            if !standalone::version_report() {
                exit(1);
            }
            return;
        },
        Directives => {
            standalone::list_directives();
            return;
        },
        None => {
        },
    }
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
    let plan, result = standalone::prepare_site(invocation.path, prepared, router);
    if !result.ok {
        write_stderr(str(invocation.path, ": ", result.error));
        if result.offset >= 0 {
            write_stderr(str(" (byte ", result.offset, ")"));
        }
        if result.system_error != 0 {
            write_stderr(str(" (system error ", result.system_error, ")"));
        }
        write_stderr("\n");
        exit(1);
    }
    var ok = true;
    if invocation.mode == standalone::Mode.Worker {
        ok = standalone::worker(invocation.path, prepared, plan);
    }
    let closed = standalone::close_prepared_site(prepared);
    if !closed {
        write_stderr("silly-server: prepared site cleanup failed\n");
        exit(1);
    }
    if !ok {
        exit(1);
    }
    if invocation.mode == standalone::Mode.Test {
        write_stdout("configuration OK\n");
    }
}
