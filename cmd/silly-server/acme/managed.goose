namespace standalone;

import silly from "../../..";

import std;

import acme.activation;
import acme.prepare;
import acme.store;
import activation;
import config;
import managed.replacement;
import managed.supervisor;
import managed.tickets;
import prepare;

fn acme_start_helper(entry: const u8[:], path: const u8[:], listeners: const silly_transport::Descriptor[:],
    mode: const u8[:], prepared: PreparedSite&, helper: Generation&) -> bool {
    var pair = silly_transport::wake_pair();
    if pair.status != silly_transport::IoStatus.Ready {
        return false;
    }
    var fds: i32[..5] = [pair.writer.fd];
    for listener in listeners {
        fds.push(listener.fd);
    }
    let pid = silly_managed_spawn(entry, path, fds, mode);
    silly_transport::close(pair.writer);
    if pid <= 0 {
        silly_transport::close(pair.reader);
        return false;
    }
    helper.pid = pid as i32;
    helper.control = pair.reader;
    let settings = managed_settings(prepared, false);
    let sent = silly_transport::write_parts(helper.control, settings, "");
    if sent.status != silly_transport::IoStatus.Ready || sent.count != settings.len
        || !managed_send(helper.control, 0) {
        managed_discard(helper);
        return false;
    }
    return true;
}

fn acme_end_helper(helper: Generation&, challenge: bool) {
    if helper.pid < 0 {
        return;
    }
    if challenge {
        managed_send(helper.control, 'X');
    }
    silly_transport::close(helper.control);
    for _ in 300 {
        if managed_reap(helper) {
            return;
        }
        sleep_ms(10);
    }
    silly_managed_terminate(helper.pid);
    for _ in 300 {
        if managed_reap(helper) {
            return;
        }
        sleep_ms(10);
    }
    managed_discard(helper);
}

struct AcmeRuntime {
    lock: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    challenge: Generation = Generation {
    },
    loader: Generation = Generation {
    },
    active: Generation = Generation {
    },
    draining: Generation = Generation {
    },
    selected: AcmeSelection = AcmeSelection {
        revision: 1,
        ..
    },
    previous_version: i64 = 0,
    retry_at: i64 = 0,
    pending: bool = false,
    reload: bool = false,
    expiry_checked_at: i64 = 0,
    expiry_warned: bool = false,
}

fn acme_managed_loop(entry: const u8[:], path: const u8[:], prepared: PreparedSite&, config: Config&,
    activation: SiteActivation&, startup: silly_transport::Descriptor&) -> bool {
    let directory = acme_namespace(config.acme);
    if !acme_ticket_preflight_file(prepared, config) {
        return false;
    }
    for action in config.actions {
        if silly_acme_state_overlaps(config.acme.state_dir, action.root_path) != 0 {
            write_stderr("silly-server: acme state-dir must be separate from file.dir roots\n");
            return false;
        }
    }
    if !acme_initialize_directory(config.acme, directory) {
        write_stderr("silly-server: cannot initialize ACME state directory\n");
        return false;
    }
    let lock = silly_acme_lock(directory);
    if lock < 0 {
        write_stderr("silly-server: ACME state store already in use or inaccessible\n");
        return false;
    }
    var lease = silly_transport::Descriptor {
        fd: lock as i32
    };
    defer silly_transport::close(lease);
    prepared.acme_version = silly_acme_read_version(directory);
    if prepared.acme_version < 0 {
        return false;
    }
    var state = AcmeRuntime {
        lock: lease,
        ..
    };
    if !acme_start_challenge(entry, path, prepared, state.challenge) {
        return false;
    }
    defer acme_end_helper(state.challenge, true);
    defer acme_end_helper(state.loader, false);
    state.selected.version = prepared.acme_version;
    acme_reap_abandoned(directory, config.hosts, state.selected.version);
    let recovered = acme_recoverable_version(state.selected.version, state.selected.version > 0,
        acme_valid_set(directory, config.hosts, state.selected.version));
    if recovered > 0 {
        prepared.acme_version = state.selected.version;
        if !acme_ticket_start(prepared, config, directory, recovered)
            || !managed_replace(entry, path, prepared, activation, state.active, state.draining) {
            return false;
        }
    }
    let initial: u8 = if state.active.pid > 0 {
        'A'
    } else {
        'B'
    };
    if startup.fd >= 0 {
        if !managed_send(startup, initial) {
            managed_discard(state.active);
            return false;
        }
        silly_transport::close(startup);
    }
    write_stderr(if state.active.pid > 0 {
            "silly-server: master active (cached ACME set)\n"
        } else {
            "silly-server: master bootstrap-ready; awaiting managed certificates\n"
        });
    let healthy = acme_run_loop(entry, path, prepared, config, activation, state);
    let stopped = managed_stop_generations(state.active, state.draining);
    return healthy && stopped;
}

fn acme_start_challenge(entry: const u8[:], path: const u8[:], prepared: PreparedSite&,
    challenge: Generation&) -> bool {
    let endpoints = silly_transport::resolve_endpoints(prepared.address, prepared.acme.challenge_port,
        prepared.has_address);
    var bound = silly_transport::activate_endpoints(endpoints, false);
    if bound.error != silly_transport::ActivationError.None {
        write_stderr("silly-server: ACME challenge listener bind failed\n");
        return false;
    }
    let started = acme_start_helper(entry, path, bound.listeners,
        "--internal-acme-challenge-v1", prepared, challenge);
    for index in bound.listeners.len {
        silly_transport::close(bound.listeners[index]);
    }
    if !started || !managed_wait(challenge.control, 'R') || !managed_send(challenge.control, 'G')
        || !managed_wait(challenge.control, 'A') {
        managed_discard(challenge);
        write_stderr("silly-server: ACME challenge service startup failed\n");
        return false;
    }
    return true;
}

fn acme_poll_loader(entry: const u8[:], path: const u8[:], prepared: PreparedSite&, state: AcmeRuntime&) {
    if state.loader.pid > 0 {
        var fds: i32[1] = [state.loader.control.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let poll = silly_transport::poll(fds, interests, events, 0);
        if poll.status == silly_transport::IoStatus.Ready && events[0] != 0 {
            var bytes: u8[16] = [0; 16];
            let read = silly_transport::read(state.loader.control, bytes);
            if read.status == silly_transport::IoStatus.Ready {
                for b in bytes[..read.count] {
                    state.pending = state.pending || b == 'N';
                }
            }
        }
        if managed_reap(state.loader) {
            state.retry_at = silly_transport::monotonic_ms().count + 120000;
        }
    } else if silly_transport::monotonic_ms().count >= state.retry_at {
        if !acme_start_helper(entry, path, [state.lock], "--internal-acme-loader-v1", prepared, state.loader) {
            state.retry_at = silly_transport::monotonic_ms().count + 120000;
            write_stderr("silly-server: ACME loader start failed; retry scheduled\n");
        }
    }
}

fn acme_refresh_generation(entry: const u8[:], path: const u8[:], prepared: PreparedSite&, config: Config&,
    activation: SiteActivation&, state: AcmeRuntime&) -> bool {
    let directory = acme_namespace(config.acme);
    let version = acme_stage_set(directory, config.hosts, state.selected.version);
    if version <= 0 {
        if version < 0 {
            write_stderr("silly-server: ACME incomplete or invalid credential set rejected\n");
        }
        return true;
    }
    let old = state.selected.version;
    prepared.acme_version = version;
    let new_owner = prepared.ticket_enabled && prepared.ticket_owner == 0;
    if !acme_ticket_start(prepared, config, directory, version) {
        prepared.acme_version = state.selected.version;
        acme_remove_set(directory, config.hosts, version);
        return true;
    }
    let request = ManagedReplacement {
        entry: entry,
        path: path,
        version: version,
        transaction: true,
    };
    let result = managed_replace_transaction(request, prepared, activation, state.active,
        state.draining, state.selected);
    prepared.acme_version = state.selected.version;
    if result == AcmeActivationResult.Activated {
        state.previous_version = old;
        write_stderr(str("silly-server: ACME active version ", version, "\n"));
        return true;
    }
    if new_owner {
        managed_ticket_owner_close(prepared);
    }
    if result == AcmeActivationResult.RollbackFailed {
        write_stderr("silly-server: permanent ACME state rollback failure; retaining staged files\n");
        return false;
    }
    acme_remove_set(directory, config.hosts, version);
    if result == AcmeActivationResult.ResumeFailed {
        return silly_managed_stopping() != 0;
    }
    write_stderr("silly-server: ACME set activation failed\n");
    return true;
}

fn acme_run_loop(entry: const u8[:], path: const u8[:], prepared: PreparedSite&, config: Config&,
    activation: SiteActivation&, state: AcmeRuntime&) -> bool {
    let directory = acme_namespace(config.acme);
    var healthy = true;
    while silly_managed_stopping() == 0 {
        managed_ticket_maintain(prepared);
        let notice = silly_managed_notice();
        if notice == 2 {
            break;
        }
        if notice == 1 {
            state.reload = true;
        }
        if managed_reap(state.challenge) {
            write_stderr("silly-server: ACME challenge service exited\n");
            healthy = false;
            break;
        }
        if state.active.pid > 0 && managed_reap(state.active) {
            write_stderr("silly-server: active worker exited unexpectedly\n");
            healthy = false;
            break;
        }
        if !managed_reap(state.draining)
            && silly_transport::monotonic_ms().count >= state.draining.retirement_deadline {
            managed_discard(state.draining);
        }
        if state.draining.pid < 0 && state.previous_version > 0 {
            acme_remove_set(directory, config.hosts, state.previous_version);
            state.previous_version = 0;
        }
        acme_poll_loader(entry, path, prepared, state);
        if silly_managed_stopping() != 0 {
            break;
        }
        let now = silly_transport::monotonic_ms().count;
        if state.active.pid > 0 && !state.expiry_warned && now >= state.expiry_checked_at {
            state.expiry_checked_at = now + 60000;
            if acme_selected_expired(directory, config.hosts, state.selected.version) {
                state.expiry_warned = true;
                write_stderr("silly-server: active ACME certificate expired; awaiting renewal\n");
            }
        }
        if state.pending && state.draining.pid < 0 {
            state.pending = false;
            let before = state.selected.version;
            if !acme_refresh_generation(entry, path, prepared, config, activation, state) {
                healthy = false;
                break;
            }
            if state.selected.version != before {
                state.expiry_warned = false;
                state.expiry_checked_at = 0;
            }
        }
        if state.reload && state.active.pid > 0 && state.draining.pid < 0 {
            state.reload = false;
            managed_replace(entry, path, prepared, activation, state.active, state.draining);
        }
        sleep_ms(100);
    }
    return healthy;
}
