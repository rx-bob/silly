namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import activation;
import cli;
import crash_report;
import descriptor_budget;
import directives;
import prepare;
import report;
import site;
import worker;

fn::main() {
    let argv = args();
    if argv.len == 2 && argv[1] == "--internal-crash-reporter" {
        if !standalone::run_crash_reporter() {
            exit(1);
        }
        return;
    }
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
    standalone::run_invocation(invocation);
}

fn run_invocation(invocation: standalone::Invocation) {
    if invocation.mode == standalone::Mode.Worker || invocation.check_bind {
        let reserved = standalone::silly_crash_reserve_standard_streams();
        if reserved != 0 {
            write_stderr(str("silly-server: standard stream setup failed (system error ", reserved, ")\n"));
            exit(1);
        }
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
    let plan, result = standalone::prepare_site(invocation.path, prepared, router,
        invocation.mode == standalone::Mode.Worker || invocation.check_bind);
    if !result.ok {
        standalone::report_prepare_error(invocation.path, result);
        exit(1);
    }
    var ok = true;
    if invocation.mode == standalone::Mode.Worker {
        ok = standalone::worker(invocation.path, prepared, plan);
    } else if invocation.check_bind {
        ok = standalone::startup_site(invocation.path, prepared, plan, true, 0);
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
        if invocation.check_bind {
            write_stdout("configuration OK (bind available)\n");
        } else {
            write_stdout("configuration OK\n");
        }
    }
}

fn report_prepare_error(path: const u8[:], result: standalone::PrepareResult) {
    if result.source.len > 0 {
        write_stderr(str(result.source, ":", result.line, ":", result.column, ": ", result.error));
    } else {
        write_stderr(str(path, ": ", result.error));
    }
    if result.descriptor_failure {
        let decision = result.descriptor_decision;
        write_stderr(str(" (max-connections ", result.descriptor_connections,
            ", additional descriptors ", decision.additional));
        if decision.required > 0 {
            write_stderr(str(", required/minimum target ", decision.required));
        } else {
            write_stderr(str(", minimum target at least ", decision.additional, " (exact target unknown)"));
        }
        if decision.known {
            if decision.stage == standalone::DescriptorStage.Verify && decision.error != 0 {
                write_stderr(", initial limits");
            }
            write_stderr(str(", soft ", standalone::descriptor_limit_text(decision.limits.soft,
                decision.limits.soft_unlimited), ", hard ", standalone::descriptor_limit_text(decision.limits.hard,
                decision.limits.hard_unlimited)));
        }
        write_stderr(")");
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
