namespace standalone;

import client from "../../packages/client";
import h3 from "../../packages/client/h3";
import quic from "../../packages/quic";
import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import acme.challenge;
import acme.loader;
import acme.store;
import activation;
import cli;
import config;
import crash_report;
import descriptor_budget;
import directives;
import managed.supervisor;
import managed.tickets;
import ocsp.updater;
import prepare;
import report;
import site;
import worker;

fn::main() {
    let argv = args();
    if standalone::dispatch_internal(argv) {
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
    if invocation.mode == standalone::Mode.Master || invocation.mode == standalone::Mode.Daemon {
        var entry: u8[4096] = [0; 4096];
        let length = standalone::silly_managed_entry(argv[0], entry);
        if length <= 0 || standalone::silly_crash_reserve_standard_streams() != 0 {
            exit(1);
        }
        var startup = silly_transport::Descriptor {
        };
        let ok = if invocation.mode == standalone::Mode.Master {
            standalone::managed_supervisor(entry[..length], invocation.path, startup)
        } else {
            standalone::managed_daemon(entry[..length], invocation.path)
        };
        if !ok {
            exit(1);
        }
        return;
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
        ticket_test: invocation.mode == standalone::Mode.Test,
    };
    let plan, result = standalone::prepare_site(invocation.path, prepared, router,
        invocation.mode == standalone::Mode.Worker || invocation.check_bind);
    if !result.ok {
        standalone::report_prepare_error(invocation.path, result);
        exit(1);
    }
    var ok = true;
    if invocation.mode == standalone::Mode.Worker && prepared.acme.enabled {
        write_stderr(str("silly-server: ACME requires managed mode; run silly-server -m master -c ",
            invocation.path, "\n"));
        ok = false;
    } else if invocation.mode == standalone::Mode.Worker {
        if prepared.error_log.len > 0 && standalone::silly_managed_log(prepared.error_log) != 0 {
            write_stderr("silly-server: error-log open failed\n");
            ok = false;
        } else {
            ok = standalone::worker(invocation.path, prepared, plan);
        }
    } else if invocation.check_bind {
        ok = standalone::startup_site(invocation.path, prepared, plan, true, 0);
        if ok && prepared.acme.enabled {
            let challenge = silly_transport::resolve_endpoints(prepared.address, prepared.acme.challenge_port,
                prepared.has_address);
            let activated = silly_transport::activate_endpoints(challenge, true);
            ok = activated.error == silly_transport::ActivationError.None;
            if !ok {
                write_stderr("silly-server: ACME challenge port unavailable\n");
            }
        }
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
        if prepared.acme_pending {
            write_stdout("ACME first issuance pending\n");
        }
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

fn managed_gate_descriptor(listeners: i32, tickets: bool, ocsp: bool) -> i32 {
    if !ocsp {
        return -1;
    }
    let fd = listeners + 4 + (if tickets {
        1
    } else {
        0
    });
    if standalone::silly_managed_validate_control(fd) != 0 || standalone::silly_managed_cloexec(fd) != 0 {
        return -2;
    }
    return fd;
}

fn internal_managed_worker(path: const u8[:], count_text: const u8[:],
    tickets: bool = false, ocsp: bool = false) -> bool {
        if count_text.len != 1 || count_text[0] < '1' || count_text[0] > '4'
            || standalone::silly_managed_validate_control(3) != 0 || standalone::silly_managed_cloexec(3) != 0 {
                write_stderr("silly-server: invalid private worker control or listener count\n");
                return false;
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
        var control = silly_transport::Descriptor {
            fd: 3
        };
        let ticket_fd: i32 = if tickets {
            count_text[0] - '0' + 4
        } else {
            -1
        };
        var ticket_descriptor = silly_transport::Descriptor {
            fd: ticket_fd
        };
        if tickets && standalone::silly_managed_cloexec(ticket_fd) != 0 {
            return false;
        }
        let gate_fd = managed_gate_descriptor(count_text[0] - '0', tickets, ocsp);
        if gate_fd == -2 {
            return false;
        }
        var prepared = standalone::PreparedSite {
            ocsp_gate: silly_transport::Descriptor {
                fd: gate_fd
            },
            ticket_inherited: tickets,
        };
        let plan, result = standalone::prepare_site(path, prepared, router, true, count_text[0] - '0', control);
        if !result.ok {
            if tickets {
                silly_transport::close(ticket_descriptor);
            }
            standalone::report_prepare_error(path, result);
            return false;
        }
        var activation = standalone::SiteActivation {
        };
        var ok = false;
        let matched = standalone::managed_listener_match(prepared, count_text[0] - '0', activation);
        if !matched {
            write_stderr("silly-server: listener mismatch\n");
        }
        let settings_match = matched && standalone::managed_candidate_settings(prepared, control);
        var ticket_match = tickets == prepared.ticket_enabled;
        if tickets {
            ticket_match = ticket_match && settings_match
                && standalone::managed_ticket_worker_attach(path, prepared, ticket_fd);
            silly_transport::close(ticket_descriptor);
        }
        if settings_match && ticket_match && (prepared.ocsp_count == 0 || ocsp) {
            ok = standalone::managed_worker(path, prepared, plan, activation, control);
        } else {
            write_stderr("silly-server: inherited listener or master settings mismatch; restart required\n");
        }
        let closed = standalone::close_prepared_site(prepared);
        return ok && closed;
    }

fn internal_acme_loader(path: const u8[:], config: standalone::Config&) -> bool {
    var prepared = standalone::PreparedSite {
    };
    standalone::prepare_settings(prepared, config);
    let directory = standalone::acme_namespace(config.acme);
    prepared.acme_version = standalone::silly_acme_read_version(directory);
    let control = silly_transport::Descriptor {
        fd: 3
    };
    if prepared.acme_version < 0 || !standalone::managed_candidate_settings(prepared, control, false) {
        write_stderr("silly-server: ACME loader configuration changed; restart required\n");
        return false;
    }
    return standalone::acme_loader_service(config, directory, control);
}

fn dispatch_internal<A>(argv: A) -> bool {
    if argv.len == 2 && argv[1] == "--internal-ocsp-fetch" {
        exit(standalone::silly_ocsp_fetch() as i32);
        return true;
    }
    if argv.len == 2 && argv[1] == "--internal-crash-reporter" {
        if !standalone::run_crash_reporter() {
            exit(1);
        }
        return true;
    }
    if argv.len == 4 && argv[1] == "--internal-acme-loader-v1" {
        var config = standalone::Config {
        };
        if argv[3] != "1" || standalone::silly_managed_cloexec(4) != 0
            || standalone::silly_managed_validate_control(3) != 0
            || standalone::silly_managed_cloexec(3) != 0 || !standalone::load_config(argv[2], config).ok
            || !config.acme.enabled || !standalone::internal_acme_loader(argv[2], config) {
                exit(1);
        }
        return true;
    }
    if argv.len == 4 && argv[1] == "--internal-acme-challenge-v1" {
        if argv[3].len != 1 || argv[3][0] < '1' || argv[3][0] > '4'
            || standalone::silly_managed_validate_control(3) != 0
            || standalone::silly_managed_cloexec(3) != 0
            || !standalone::acme_challenge_service(argv[2], argv[3][0] - '0',
            silly_transport::Descriptor {
                fd: 3
            }) {
                exit(1);
            }
        return true;
    }
    if argv.len == 4 && (argv[1] == "--internal-managed-worker-ocsp-v3" ||
        argv[1] == "--internal-managed-worker-ticket-ocsp-v3") {
            let tickets = argv[1] == "--internal-managed-worker-ticket-ocsp-v3";
            if !standalone::internal_managed_worker(argv[2], argv[3], tickets, true) {
                exit(1);
            }
            return true;
    }
    if argv.len == 4 && argv[1] == "--internal-managed-worker-ticket-v2" {
        if !standalone::internal_managed_worker(argv[2], argv[3], true) {
            exit(1);
        }
        return true;
    }
    if argv.len == 4 && argv[1] == "--internal-managed-worker-v1" {
        if !standalone::internal_managed_worker(argv[2], argv[3]) {
            exit(1);
        }
        return true;
    }
    if argv.len == 4 && argv[1] == "--internal-managed-daemon-v1" {
        var startup = silly_transport::Descriptor {
            fd: 3
        };
        if standalone::silly_managed_validate_control(3) != 0
            || standalone::silly_managed_cloexec(3) != 0 || standalone::silly_managed_detach() != 0
            || !standalone::managed_supervisor(argv[0], argv[2], startup) {
                exit(1);
        }
        return true;
    }
    return false;
}
