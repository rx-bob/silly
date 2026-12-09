namespace standalone;

import os;
import std;

enum Mode {
    Worker,
    Test,
    Master,
    Daemon,
}

enum Report {
    None,
    Help,
    Version,
    Directives,
}

struct Invocation {
    check_bind: bool = false,
    mode: Mode = Mode.Worker,
    report: Report = Report.None,
    path: const u8[:] = "silly.conf",
    error: const u8[:] = "",
}

fn choose_mode(invocation: Invocation&, explicit: bool&, value: const u8[:]) {
    if value != "worker" && value != "test" && value != "master" && value != "daemon" {
        invocation.error = "unknown mode";
        return;
    }
    let mode = if value == "test" {
        Mode.Test
    } else if value == "master" {
        Mode.Master
    } else if value == "daemon" {
        Mode.Daemon
    } else {
        Mode.Worker
    };
    if explicit && invocation.mode != mode {
        invocation.error = "incompatible mode choices";
        return;
    }
    invocation.mode = mode;
    explicit = true;
}

fn choose_report(invocation: Invocation&, report: Report) {
    if invocation.report != Report.None && invocation.report != report {
        invocation.error = "incompatible report choices";
    }
    invocation.report = report;
}

fn parse_invocation<A>(arguments: A) -> Invocation {
    var invocation = Invocation {
    };
    var explicit = false;
    var index = 0;
    while index < arguments.len {
        let arg = arguments[index];
        index += 1;
        if arg == "-h" || arg == "--help" {
            choose_report(invocation, Report.Help);
        } else if arg == "-v" || arg == "--version" {
            choose_report(invocation, Report.Version);
        } else if arg == "--list-directives" {
            choose_report(invocation, Report.Directives);
        } else if arg == "--check-bind" {
            invocation.check_bind = true;
        } else if arg == "-t" || arg == "--test" {
            choose_mode(invocation, explicit, "test");
        } else {
            let split = find(arg, "=");
            let option = if split >= 0 {
                arg[..split]
            } else {
                arg
            };
            let conf = option == "--conf" || option == "-c";
            let mode = option == "--mode" || option == "-m";
            if !conf && !mode {
                invocation.error = "unknown option or positional argument";
                break;
            }
            var operand = arg[..0];
            if split >= 0 && (option == "--conf" || option == "--mode") {
                operand = arg[split + 1..];
            } else if split < 0 && index < arguments.len && !starts_with(arguments[index], "-") {
                operand = arguments[index];
                index += 1;
            }
            if operand.len == 0 {
                invocation.error = "missing option argument";
            } else if conf {
                invocation.path = operand;
            } else {
                choose_mode(invocation, explicit, operand);
            }
        }
        if invocation.error.len > 0 {
            break;
        }
    }
    if invocation.check_bind && (!explicit || invocation.mode != Mode.Test || invocation.report != Report.None) {
        invocation.error = "--check-bind requires explicit test mode without a report";
    }
    return invocation;
}

fn help() {
    write_stdout("silly-server: foreground configured web server\n");
    write_stdout("Usage: silly-server [-c|--conf FILE] [-m|--mode worker|test|master|daemon] [-t|--test]\n");
    write_stdout("  -h, --help              show help\n  -v, --version           report linked build capabilities\n");
    write_stdout("  --list-directives      list supported directive names (listen supports port or host/port map)\n");
    write_stdout("Default: worker mode, ./silly.conf. Config syntax: bounded block or flow YAML (including JSON).\n");
    write_stdout("One shared TCP listener with multiple hosts and ordered file.dir paths.\n");
    write_stdout("Proxy routes default to 2000 ms idle upstream retention.\n");
    write_stdout("proxy.forward.close-connection defaults OFF.\n");
    write_stdout("Integer listen binds supported wildcard interfaces; specify host: 127.0.0.1 for loopback.\n  --check-bind           check live port availability in test mode (default test is offline).\nFor managed certificates, set a global acme account and host-level listen.ssl: {}.\nUse certificate-file and key-file inside listen.ssl for manual TLS.\n");
    write_stdout("Master and daemon supervise configured workers; SIGHUP reloads, TERM stops.\n");
}
