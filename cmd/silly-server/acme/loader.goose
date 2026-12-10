namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import acme.loader_tokens;
import config;
import configuration.types;
import managed.supervisor;
import pid_file;
import tls.acme_clock;

extern fn silly_acme_executable(path: const u8[:]) -> i64;

extern fn silly_acme_loader_environment(url: const u8[:], trust: const u8[:]) -> i64;

extern fn silly_acme_loader_spawn(argv: const u8[:], input: i32[:]) -> i64;

extern fn silly_acme_loader_result(pid: i32) -> i64;

extern fn silly_acme_loader_signal(pid: i32, force: i32) -> i64;

const ACME_HOUR_MS = 3600000;
const ACME_ORDER_TIMEOUT_MS = 300000;

struct LoaderService {
    control: silly_transport::Descriptor,
    tokens: silly::FileRoot,
    stopped: bool = false,
}
struct LoaderCommand {
    argv: u8[>..] = [],
}
struct LoaderChild {
    pid: i32,
    input: silly_transport::Descriptor,
}
struct LoaderCertificate {
    state: i64,
    lifetime: i64,
    remaining: i64,
    digest: u8[32],
}

fn acme_loader_executable(acme: AcmeConfig&, output: u8[:]) -> i64 {
    let name = if acme.loader.len == 0 {
        str("lego")
    } else if acme.loader[0] == '/' {
        str(acme.loader)
    } else {
        str("./", acme.loader)
    };
    let count = silly_managed_entry(name, output);
    return if count > 0 && silly_acme_executable(output[..count]) == 1 {
        count
    } else {
        -1
    };
}

fn acme_loader_available(acme: AcmeConfig&) -> bool {
    var path: u8[4096] = [0; 4096];
    return acme_loader_executable(acme, path) > 0;
}

fn acme_loader_service(config: Config&, directory: u8[:], control: silly_transport::Descriptor) -> bool {
    if !config.acme.enabled || directory.len == 0 || silly_managed_signals() != 0
        || silly_acme_loader_environment(config.acme.directory_url, config.acme.directory_ca_file) != 0 {
        return false;
    }
    let public = silly::open_file_root(str(directory, "/webroot/.well-known/acme-challenge"));
    if !public.ok {
        return false;
    }
    var service = LoaderService {
        control: control,
        tokens: public.root,
    };
    defer silly::close_file_root(service.tokens);
    update_loader_tokens(service.tokens.fd, true);
    defer update_loader_tokens(service.tokens.fd, true);
    if loader_outputs_present(config, directory) {
        notify_acme_update(service);
    }
    var backoff: i64 = 120000;
    while !service.stopped {
        var path: u8[4096] = [0; 4096];
        let count = acme_loader_executable(config.acme, path);
        var next: i64 = -1;
        if count <= 0 {
            write_stderr("silly-server: ACME loader executable unavailable\n");
        } else if config.acme.loader.len == 0 {
            next = lego_cycle(service, config, directory, path[..count]);
        } else {
            run_custom_loader(service, config, directory, path[..count]);
        }
        if next < 0 {
            next = backoff;
            backoff = min(backoff * 2, ACME_HOUR_MS);
        } else {
            backoff = 120000;
        }
        let deadline = silly_transport::monotonic_ms().count + next;
        while !service.stopped {
            let remaining = deadline - silly_transport::monotonic_ms().count;
            if remaining <= 0 {
                break;
            }
            wait_loader(service, min(remaining, 1000) as i32, false);
        }
    }
    return true;
}

fn loader_outputs_present(config: Config&, directory: u8[:]) -> bool {
    for host in config.hosts {
        if host.acme_name.len > 0
            && loader_certificate(str(directory, "/certificates/", host.acme_name, ".crt")).state != 1 {
            return false;
        }
    }
    return true;
}

fn loader_argument(command: LoaderCommand&, value: u8[:]) {
    command.argv.append(value);
    command.argv.push(0);
}

fn wait_loader(service: LoaderService&, ms: i32, accept_notice: bool) {
    var fds: i32[1] = [service.control.fd];
    var interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let polled = silly_transport::poll(fds, interests, events, ms);
    let notice = silly_managed_notice();
    let polled_ok = polled.status == silly_transport::IoStatus.Ready
        || polled.status == silly_transport::IoStatus.Interrupted;
    if notice == 2 || events[0] != 0 || !polled_ok {
        service.stopped = true;
    } else if notice == 1 && accept_notice {
        notify_acme_update(service);
    }
}

fn notify_acme_update(service: LoaderService&) {
    let sent = silly_transport::write_parts(service.control, "N", "");
    if sent.status != silly_transport::IoStatus.Ready && sent.status != silly_transport::IoStatus.WouldBlock {
        service.stopped = true;
    }
}

fn stop_loader_child(child: LoaderChild&) {
    silly_transport::close(child.input);
    for stage in 2 {
        if stage == 1 {
            silly_acme_loader_signal(child.pid, 0);
        }
        for i in 50 {
            if silly_acme_loader_result(child.pid) != 0 {
                return;
            }
            sleep_ms(5);
        }
    }
    silly_acme_loader_signal(child.pid, 1);
    while silly_acme_loader_result(child.pid) == 0 {
        sleep_ms(5);
    }
}

fn run_loader_command(service: LoaderService&, command: LoaderCommand&, timeout: i64,
    custom: bool, publish: bool) -> bool {
    var input: i32[1] = [-1];
    let pid = silly_acme_loader_spawn(command.argv, input);
    if pid < 0 {
        write_stderr(str("silly-server: ACME loader spawn failed (system error ", -pid, ")\n"));
        return false;
    }
    var child = LoaderChild {
        pid: pid as i32,
        input: silly_transport::Descriptor {
            fd: input[0]
        }
    };
    let started = silly_transport::monotonic_ms().count;
    while !service.stopped {
        let result = silly_acme_loader_result(child.pid);
        if result != 0 {
            silly_transport::close(child.input);
            if custom {
                wait_loader(service, 0, true);
            }
            if result < 0 {
                write_stderr(str("silly-server: ACME loader wait failed (system error ", -result, ")\n"));
            } else if result >= 257 {
                write_stderr(str("silly-server: ACME loader terminated by signal ", result - 257, "\n"));
            } else if result != 1 || custom {
                write_stderr(str("silly-server: ACME loader exited with status ", result - 1, "\n"));
            }
            return result == 1;
        }
        if timeout > 0 && silly_transport::monotonic_ms().count - started >= timeout {
            write_stderr("silly-server: ACME loader timed out\n");
            break;
        }
        if publish {
            update_loader_tokens(service.tokens.fd, false);
        }
        wait_loader(service, if custom {
                1000
            } else {
                50
            }, custom);
    }
    stop_loader_child(child);
    return false;
}

fn run_custom_loader(service: LoaderService&, config: Config&, directory: u8[:], path: u8[:]) {
    var check = LoaderCommand {
    };
    loader_argument(check, path);
    loader_argument(check, "--check");
    if !run_loader_command(service, check, 15000, false, false) || service.stopped {
        return;
    }
    var command = LoaderCommand {
    };
    let pid = str(silly_pid_current());
    let args: (const u8[:])[7] = [path, "--pid", pid, "--directory", directory, "--email", config.acme.email];
    for arg in args {
        loader_argument(command, arg);
    }
    for host in config.hosts {
        if host.acme_name.len > 0 {
            loader_argument(command, host.acme_name);
        }
    }
    run_loader_command(service, command, 0, true, false);
}

fn loader_certificate(path: u8[:]) -> LoaderCertificate {
    var times: i64[2] = [0; 2];
    var digest: u8[32] = [0; 32];
    let state = silly_tls::acme_clock(path, times, digest);
    return LoaderCertificate {
        state: state,
        lifetime: times[0],
        remaining: times[1],
        digest: digest
    };
}

fn renewal_delay_ms(lifetime: i64, remaining: i64) -> i64 {
    let window = min(lifetime / 3, 30 * 86400);
    return max(0, min(3600, remaining - window)) * 1000;
}

fn lego_cycle(service: LoaderService&, config: Config&, directory: u8[:], path: u8[:]) -> i64 {
    var due_at = silly_transport::monotonic_ms().count + ACME_HOUR_MS;
    var changed = false;
    var failed = false;
    for host in config.hosts {
        if host.acme_name.len == 0 || service.stopped {
            continue;
        }
        let certificate = str(directory, "/certificates/", host.acme_name, ".crt");
        let before = loader_certificate(certificate);
        if before.state < 0 {
            write_stderr(str("silly-server: unreadable ACME loader certificate for ", host.acme_name, "\n"));
            failed = true;
            continue;
        }
        let delay = renewal_delay_ms(before.lifetime, before.remaining);
        if delay > 0 {
            due_at = min(due_at, silly_transport::monotonic_ms().count + delay);
            continue;
        }
        var cmd = LoaderCommand {
        };
        let webroot = str(directory, "/webroot");
        let args: (const u8[:])[15] = [path, "--path", directory, "--server", config.acme.directory_url[..], "--email",
            config.acme.email[..], "--accept-tos", "--http", "--http.webroot", webroot[..], "--http.delay", "1s",
            "--domains", host.acme_name[..]];
        for arg in args {
            loader_argument(cmd, arg);
        }
        if before.state == 0 {
            loader_argument(cmd, "run");
        } else {
            for arg in["renew", "--ari-disable", "--no-random-sleep", "--days", "31"] {
                loader_argument(cmd, arg);
            }
        }
        if !run_loader_command(service, cmd, ACME_ORDER_TIMEOUT_MS, false, true) {
            failed = true;
            continue;
        }
        let after = loader_certificate(certificate);
        if after.state != 1 || (before.state == 1 && before.digest == after.digest) {
            write_stderr(str("silly-server: ACME loader produced no renewed certificate for ", host.acme_name, "\n"));
            failed = true;
            continue;
        }
        changed = true;
        let recheck = max(1000, renewal_delay_ms(after.lifetime, after.remaining));
        due_at = min(due_at, silly_transport::monotonic_ms().count + recheck);
    }
    if changed && !service.stopped {
        notify_acme_update(service);
    }
    return if failed {
        -1
    } else {
        max(0, due_at - silly_transport::monotonic_ms().count)
    };
}
