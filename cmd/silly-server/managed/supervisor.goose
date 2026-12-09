namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import acme.managed;
import activation;
import config;
import configuration.types;
import descriptor_budget;
import managed.replacement;
import managed.tickets;
import pid_file;
import prepare;
import tls.shared_tickets;

extern fn silly_managed_detach() -> i64;

extern fn silly_managed_entry(input: const u8[:], output: u8[:]) -> i64;

extern fn silly_managed_log(path: const u8[:]) -> i64;

extern fn silly_managed_signals() -> i64;

extern fn silly_managed_stopping() -> i64;

extern fn silly_managed_terminate(pid: i32) -> i64;

extern fn silly_managed_notice() -> i64;

extern fn silly_managed_spawn(entry: const u8[:], config: const u8[:], fds: const i32[:], mode: const u8[:]) -> i64;

extern fn silly_managed_reap(pid: i32) -> i64;

extern fn silly_managed_kill(pid: i32) -> i64;

extern fn silly_managed_cloexec(fd: i32) -> i64;

extern fn silly_managed_socket(fd: i32, fields: i32[:], bytes: u8[:]) -> i64;

extern fn silly_managed_validate_control(fd: i32) -> i64;

struct Generation {
    retired_ticket_owner: i64 = 0,
    pid: i32 = -1,
    retirement_deadline: i64 = 0,
    control: silly_transport::Descriptor = silly_transport::Descriptor {
    },
}

fn managed_settings(prepared: PreparedSite&, include_tickets: bool = true) -> u8[>..] {
    var bytes: u8[>..] = [];
    bytes.append("silly-managed-1");
    bytes.append(str(prepared.pid_path.len, ":", prepared.pid_path,
        prepared.error_log.len, ":", prepared.error_log,
        prepared.unix_owner.len, ":", prepared.unix_owner,
        prepared.unix_group.len, ":", prepared.unix_group,
        ":", prepared.unix_permission, "\n"));
    if prepared.acme.enabled {
        bytes.append(str("acme:", prepared.port, ":", prepared.address.len, ":", prepared.address,
            ":", prepared.user_name.len, ":", prepared.user_name, ":", prepared.acme.challenge_port, ":",
            prepared.acme.state_dir.len, ":", prepared.acme.state_dir,
            prepared.acme.directory_url.len, ":", prepared.acme.directory_url,
            prepared.acme.directory_ca_file.len, ":", prepared.acme.directory_ca_file,
            prepared.acme.loader.len, ":", prepared.acme.loader,
            prepared.acme.email.len, ":", prepared.acme.email,
            prepared.acme_names.len, ":", prepared.acme_names,
            prepared.acme_version, "\n"));
    }
    if include_tickets && prepared.ticket_enabled {
        bytes.append(str("tickets-v2:", prepared.tickets.lifetime_seconds, ":", prepared.max_tickets, ":",
            prepared.tickets.store_file, ":", prepared.tickets.service_uid, ":",
            prepared.tickets.file_path.len, ":", prepared.tickets.file_path, "\n"));
    }
    return bytes;
}

fn managed_send(control: silly_transport::Descriptor, command: u8) -> bool {
    var bytes: u8[1] = [command];
    let result = silly_transport::write_parts(control, bytes, bytes[..0]);
    return result.status == silly_transport::IoStatus.Ready && result.count == 1;
}

fn managed_clock_now() -> i64 {
    let clock = silly_transport::monotonic_ms();
    if clock.status != silly_transport::IoStatus.Ready || clock.count < 0 {
        return -1;
    }
    return clock.count;
}

fn managed_deadline_after(timeout: i64) -> i64 {
    let now = managed_clock_now();
    if now < 0 || timeout < 0 || timeout > 9223372036854775807 - now {
        return -1;
    }
    return now + timeout;
}

fn managed_receive(control: silly_transport::Descriptor, timeout_ms: i32) -> i64 {
    var fds: i32[1] = [control.fd];
    var interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let deadline = managed_deadline_after(timeout_ms);
    if deadline < 0 {
        return -1;
    }
    while true {
        if silly_managed_stopping() != 0 {
            return -1;
        }
        let now = managed_clock_now();
        if now < 0 {
            return -1;
        }
        let remaining = deadline - now;
        if remaining < 0 {
            return -2;
        }
        let polled = silly_transport::poll(fds, interests, events, remaining as i32);
        if polled.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        if polled.status != silly_transport::IoStatus.Ready {
            return -1;
        }
        if events[0] == 0 {
            return -2;
        }
        break;
    }
    var bytes: u8[1] = [0];
    let result = silly_transport::read(control, bytes);
    if result.status != silly_transport::IoStatus.Ready || result.count != 1 {
        return -1;
    }
    return bytes[0];
}

fn managed_wait(control: silly_transport::Descriptor, expected: u8) -> bool {
    return managed_receive(control, 15000) == expected;
}

fn managed_listener_match(prepared: PreparedSite&, count: i32, activation: SiteActivation&) -> bool {
    if count < 1 || count > 4 {
        return false;
    }
    var endpoints = silly_transport::EndpointPlan {
    };
    if prepared.listen_kind != ListenKind.Unix {
        endpoints = silly_transport::resolve_endpoints(prepared.address, prepared.port, prepared.has_address);
        if !endpoints.ready || endpoints.endpoints.len != count {
            return false;
        }
    } else if count != 1 {
        return false;
    }
    var matched: bool[4] = [false; 4];
    for index in count {
        let fd = index + 4;
        var fields: i32[3] = [0; 3];
        var bytes: u8[108] = [0; 108];
        let length = silly_managed_socket(fd, fields, bytes);
        if length < 0 || silly_managed_cloexec(fd) != 0 {
            write_stderr(str("silly-server: fd ", fd, " listener inspection failed: ", length, "\n"));
            return false;
        }
        if prepared.listen_kind == ListenKind.Unix {
            if fields[0] != 1 || bytes[..length] != prepared.unix_path {
                return false;
            }
        } else {
            var found = false;
            for i in endpoints.endpoints.len {
                let endpoint = endpoints.endpoints[i];
                if !matched[i] && endpoint.family == fields[0] && endpoint.port == fields[1]
                    && endpoint.scope == fields[2] && endpoint.address == bytes[..16] {
                    matched[i] = true;
                    found = true;
                    break;
                }
            }
            if !found {
                write_stderr(str("silly-server: endpoint mismatch: family ", fields[0], " port ", fields[1], "\n"));
                return false;
            }
        }
        activation.listeners.push(silly_transport::Descriptor {
                fd: fd,
            });
    }
    activation.ready = site_options_valid_for_listeners(prepared, count);
    return activation.ready;
}

fn managed_candidate_settings(prepared: PreparedSite&, control: silly_transport::Descriptor,
    include_tickets: bool = true) -> bool {
    let settings = managed_settings(prepared, include_tickets);
    for byte in settings {
        let actual = managed_receive(control, 1000);
        if actual != byte {
            write_stderr("silly-server: candidate master settings differ\n");
            return false;
        }
    }
    return managed_wait(control, 0);
}

fn managed_candidate_version(control: silly_transport::Descriptor) -> i64 {
    var version: i64 = 0;
    for _ in 20 {
        let byte = managed_receive(control, 1000);
        if byte == 0 {
            return version;
        }
        if byte < '0' || byte > '9' || version > (9223372036854775807 - 9) / 10 {
            return -1;
        }
        version = version * 10 + byte - '0';
    }
    return -1;
}

fn managed_start(entry: const u8[:], path: const u8[:], prepared: PreparedSite&,
    activation: SiteActivation&, generation: Generation&) -> bool {
    var pair = silly_transport::wake_pair();
    if pair.status != silly_transport::IoStatus.Ready {
        return false;
    }
    var fds: i32[..6] = [];
    fds.push(pair.writer.fd);
    for listener in activation.listeners {
        fds.push(listener.fd);
    }
    var mode: const u8[:] = "--internal-managed-worker-v1";
    if prepared.ticket_owner != 0 {
        let fd = silly_tls::silly_tls_ticket_shared_fd(prepared.ticket_owner);
        if fd < 0 {
            silly_transport::close(pair.writer);
            silly_transport::close(pair.reader);
            return false;
        }
        fds.push(fd);
        mode = "--internal-managed-worker-ticket-v2";
    }
    let pid = silly_managed_spawn(entry, path, fds, mode);
    silly_transport::close(pair.writer);
    if pid < 0 {
        silly_transport::close(pair.reader);
        write_stderr(str("silly-server: replacement spawn failed (system error ", -pid, ")\n"));
        return false;
    }
    generation.pid = pid as i32;
    generation.control = pair.reader;
    if prepared.acme.enabled {
        let version = str(prepared.acme_version);
        let version_sent = silly_transport::write_parts(generation.control, version, "");
        if version_sent.status != silly_transport::IoStatus.Ready || version_sent.count != version.len
            || !managed_send(generation.control, 0) {
            return false;
        }
    }
    let settings = managed_settings(prepared);
    let sent = silly_transport::write_parts(generation.control, settings, "");
    if sent.status != silly_transport::IoStatus.Ready || sent.count != settings.len {
        write_stderr("silly-server: candidate settings send failed\n");
        return false;
    }
    if !managed_send(generation.control, 0) {
        write_stderr("silly-server: candidate settings terminator failed\n");
        return false;
    }
    if !managed_ticket_wait(prepared, generation.control, 'R') {
        write_stderr("silly-server: invalid candidate readiness\n");
        return false;
    }
    return true;
}

fn managed_reap(generation: Generation&) -> bool {
    if generation.pid < 0 {
        return true;
    }
    if silly_managed_reap(generation.pid) == 0 {
        return false;
    }
    if generation.control.fd >= 0 {
        silly_transport::close(generation.control);
    }
    generation.pid = -1;
    if generation.retired_ticket_owner != 0 {
        silly_tls::silly_tls_ticket_shared_free(generation.retired_ticket_owner);
        generation.retired_ticket_owner = 0;
    }
    return true;
}

fn managed_discard(generation: Generation&) {
    if generation.pid > 0 {
        silly_managed_kill(generation.pid);
        while !managed_reap(generation) {
            sleep_ms(1);
        }
    }
}

fn managed_loop(entry: const u8[:], path: const u8[:], prepared: PreparedSite&,
    activation: SiteActivation&, startup: silly_transport::Descriptor&) -> bool {
    var active = Generation {
    };
    var draining = Generation {
    };
    if !managed_replace(entry, path, prepared, activation, active, draining) {
        return false;
    }
    write_stderr(str("silly-server: master ", silly_pid_current(), " active\n"));
    if startup.fd >= 0 {
        if !managed_send(startup, 'A') {
            managed_discard(active);
            return false;
        }
        silly_transport::close(startup);
    }
    var pending = false;
    while true {
        managed_ticket_maintain(prepared);
        let notice = silly_managed_notice();
        if notice == 2 {
            break;
        }
        if notice == 1 {
            pending = true;
        }
        if !managed_reap(draining)
            && silly_transport::monotonic_ms().count >= draining.retirement_deadline {
            write_stderr("silly-server: old generation retirement deadline exceeded\n");
            managed_discard(draining);
        }
        if managed_reap(active) {
            write_stderr("silly-server: active worker exited unexpectedly\n");
            managed_discard(draining);
            return false;
        }
        if silly_managed_stopping() != 0 {
            break;
        }
        if pending && draining.pid < 0 {
            pending = false;
            managed_replace(entry, path, prepared, activation, active, draining);
        }
        var fds: i32[1] = [active.control.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        silly_transport::poll(fds, interests, events, 100);
    }
    return managed_stop_generations(active, draining);
}

fn managed_stop_generations(active: Generation&, draining: Generation&) -> bool {
    if active.pid > 0 {
        managed_send(active.control, 'X');
        silly_transport::close(active.control);
    }
    for i in 3000 {
        if managed_reap(active) && managed_reap(draining) {
            return true;
        }
        sleep_ms(10);
    }
    managed_discard(active);
    managed_discard(draining);
    return true;
}

fn managed_supervisor(entry: const u8[:], path: const u8[:], startup: silly_transport::Descriptor&) -> bool {
    var config = Config {
    };
    let loaded = load_config(path, config);
    if !loaded.ok {
        write_stderr(str(path, ": ", loaded.error, "\n"));
        return false;
    }
    var prepared = PreparedSite {
    };
    prepare_settings(prepared, config);
    if startup.fd >= 0 && prepared.error_log.len == 0 {
        write_stderr("silly-server: daemon requires error-log\n");
        return false;
    }
    if prepared.error_log.len > 0 && silly_managed_log(prepared.error_log) != 0 {
        write_stderr("silly-server: error-log open failed\n");
        return false;
    }
    if silly_managed_signals() != 0 {
        return false;
    }
    let unix = prepared.listen_kind == ListenKind.Unix;
    let listeners = listener_budget(unix, prepared.has_address, prepared.address);
    let budget = master_descriptor_budget(listeners, unix, prepared.pid_path.len > 0,
        if prepared.acme.enabled {
            listeners
        } else {
            0
        }, prepared.ticket_enabled);
    if !descriptor_startup_allowed(live_descriptor_budget(budget)) {
        write_stderr("silly-server: master descriptor budget unavailable\n");
        return false;
    }
    var lease = PidLease {
    };
    if acquire_pid(lease, prepared.pid_path) != 0 {
        write_stderr("silly-server: master PID acquisition failed\n");
        return false;
    }
    var activation = activate_site(path, prepared, false);
    var ok = false;
    if activation.ready && (prepared.acme.enabled || managed_ticket_owner_start(prepared, config)) {
        if prepared.acme.enabled {
            ok = acme_managed_loop(entry, path, prepared, config, activation, startup);
        } else {
            ok = managed_loop(entry, path, prepared, activation, startup);
        }
    }
    managed_ticket_owner_close(prepared);
    let released = release_site(path, prepared, activation);
    let retired = retire_pid(lease);
    return ok && released && retired;
}

fn managed_daemon(entry: const u8[:], path: const u8[:]) -> bool {
    var pair = silly_transport::wake_pair();
    if pair.status != silly_transport::IoStatus.Ready {
        return false;
    }
    let fds: i32[1] = [pair.writer.fd];
    let pid = silly_managed_spawn(entry, path, fds, "--internal-managed-daemon-v1");
    silly_transport::close(pair.writer);
    if pid < 0 {
        silly_transport::close(pair.reader);
        return false;
    }
    var generation = Generation {
        pid: pid as i32,
        control: pair.reader,
    };
    let ready = managed_receive(pair.reader, 20000);
    if ready != 'A' && ready != 'B' {
        silly_managed_terminate(generation.pid);
        for i in 3500 {
            if managed_reap(generation) {
                break;
            }
            sleep_ms(10);
        }
        managed_discard(generation);
        write_stderr("silly-server: daemon startup failed\n");
        return false;
    }
    silly_transport::close(pair.reader);
    return true;
}
