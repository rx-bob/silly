namespace standalone;

import silly from "../../..";

import std;

import acme.activation;
import acme.store;
import activation;
import managed.generation;
import managed.supervisor;
import managed.ticket_stage;
import managed.tickets;
import prepare;

struct ManagedReplacement {
    entry: const u8[:],
    path: const u8[:],
    version: i64,
    transaction: bool,
}

fn managed_resume_owner(active: Generation&, prepared: PreparedSite&) -> bool {
    if silly_managed_stopping() != 0 {
        return false;
    }
    var restored = false;
    if managed_send(active.control, 'U') {
        var reply = managed_ticket_receive(prepared, active.control);
        if reply == 'Q' {
            reply = managed_ticket_receive(prepared, active.control);
        }
        restored = reply == 'A';
    }
    if !restored && silly_managed_stopping() == 0 {
        write_stderr("silly-server: old worker did not resume; no viable accepting generation\n");
        managed_discard(active);
    }
    return restored;
}

fn managed_retire_owner(active: Generation&, draining: Generation&, prepared: PreparedSite&) {
    draining = active;
    settle_paused_owner(prepared);
    managed_send(draining.control, 'D');
    silly_transport::close(draining.control);
    draining.retirement_deadline = silly_transport::monotonic_ms().count + 35000;
}

fn settle_paused_owner(prepared: PreparedSite&) {
    let deadline = managed_deadline_after(500);
    if deadline < 0 {
        return;
    }
    while silly_managed_stopping() == 0 {
        let now = managed_clock_now();
        if now < 0 || now >= deadline {
            break;
        }
        managed_ticket_maintain(prepared);
        sleep_ms(10);
    }
}

fn managed_replace(entry: const u8[:], path: const u8[:], prepared: PreparedSite&,
    activation: SiteActivation&, active: Generation&, draining: Generation&) -> bool {
    var selection = AcmeSelection {
    };
    let request = ManagedReplacement {
        entry: entry,
        path: path,
        version: prepared.acme_version,
        transaction: false,
    };
    return managed_replace_transaction(request, prepared, activation, active, draining,
        selection) == AcmeActivationResult.Activated;
}

fn managed_replace_transaction(request: ManagedReplacement, prepared: PreparedSite&, activation: SiteActivation&,
    active: Generation&, draining: Generation&, selected: AcmeSelection&) -> AcmeActivationResult {
    var candidate = Generation {
    };
    var next = PreparedSite {
    };
    fn prepare() -> bool {
        return stage_ticket_candidate(request.path, prepared, next, activation)
            && managed_start(request.entry, request.path, next, activation, candidate);
    }

    fn pause() -> bool {
        return managed_send(active.control, 'P') && managed_ticket_wait(next, active.control, 'Q');
    }

    fn grant() -> bool {
        return managed_send(candidate.control, 'G') && managed_ticket_wait(next, candidate.control, 'A');
    }

    fn abort() {
        managed_discard(candidate);
        write_stderr("silly-server: candidate preparation or handoff failed; see preceding diagnostics\n");
    }

    fn resume() -> bool {
        return managed_resume_owner(active, next);
    }

    fn retire() {
        managed_retire_owner(active, draining, next);
    }

    fn persist(version: i64) -> bool {
        return silly_acme_write_version(acme_namespace(prepared.acme), version) == 0;
    }

    fn restore(version: i64) -> bool {
        let directory = acme_namespace(prepared.acme);
        if silly_acme_read_version(directory) == version {
            return silly_acme_sync_directory(directory) == 0;
        }
        return silly_acme_write_version(directory, version) == 0;
    }
    let result = if request.transaction {
        activate_acme_set(selected, AcmeSubmission {
                revision: selected.revision,
                version: request.version,
                complete: true,
                validated: true,
            }, active.pid > 0, prepare, pause, persist, grant, abort, restore, resume, retire)
    } else if handoff_generation(active.pid > 0, prepare, pause, grant, abort, resume, retire) {
        AcmeActivationResult.Activated
    } else {
        AcmeActivationResult.GrantFailed
    };
    if result == AcmeActivationResult.Activated {
        commit_ticket_candidate(prepared, next, draining);
        active = candidate;
    } else {
        abort_ticket_candidate(prepared, next);
    }
    return result;
}
