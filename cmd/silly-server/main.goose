namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import activation;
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
        standalone::report_prepare_error(invocation.path, result);
        exit(1);
    }
    var ok = true;
    if invocation.mode == standalone::Mode.Worker {
        ok = standalone::worker(invocation.path, prepared, plan);
    } else if invocation.check_bind {
        var activation = standalone::activate_site(invocation.path, prepared, true);
        ok = activation.error == silly_transport::ActivationError.None;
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

fn report_prepare_error(path: const u8[:], result: standalone::PrepareResult) {
    if result.source.len > 0 {
        write_stderr(str(result.source, ":", result.line, ":", result.column, ": ", result.error));
    } else {
        write_stderr(str(path, ": ", result.error));
    }
    if result.parent_source.len > 0 {
        write_stderr(str(" (included from ", result.parent_source, ":", result.parent_line, ")"));
    }
    if result.offset >= 0 {
        write_stderr(str(" (byte ", result.offset, ")"));
    }
    if result.system_error != 0 {
        write_stderr(str(" (system error ", result.system_error, ")"));
    }
    write_stderr("\n");
}
