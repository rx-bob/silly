namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import acme.prepare;
import config;
import managed.supervisor;
import prepare;
import ticket_file;
import tls.file_set;
import tls.shared_tickets;
import tls.ticket_rotation;
import tls.tls;

fn managed_ticket_scope(path: const u8[:], prepared: PreparedSite&) -> u8[>..] {
    return str("silly-ticket-scope-1:", path.len, ":", path, ":", prepared.listen_kind, ":",
        prepared.has_address, ":", prepared.address.len, ":", prepared.address, ":", prepared.port, ":",
        prepared.unix_path.len, ":", prepared.unix_path, ":", prepared.tickets.lifetime_seconds, ":",
        prepared.tickets.store_file, ":", prepared.max_tickets, ":", prepared.tickets.service_uid, ":",
        prepared.tickets.file_path.len, ":",
        prepared.tickets.file_path);
}

fn managed_ticket_error(config: Config&, mark: ConfigMark, message: const u8[:]) -> bool {
    let failure = prepare_failure_at(config, mark, message);
    if failure.source.len > 0 {
        write_stderr(str(failure.source, ":", failure.line, ":", failure.column, ": ", failure.error, "\n"));
    } else {
        write_stderr(str("silly-server: ", failure.error, "\n"));
    }
    return false;
}

fn managed_ticket_owner_start(prepared: PreparedSite&, config: Config&) -> bool {
    if !prepared.ticket_enabled {
        return true;
    }
    if !prepared.acme.enabled {
        let context, error = silly_tls::prepare_with_policy(prepared.tls_chain_path, prepared.tls_key_path,
            silly_tls::Policy {
                tickets: silly_tls::Tickets.Off
            });
        if context.handle == 0 || error.field != silly_tls::PolicyField.None {
            return managed_ticket_error(config, config.tls_mark,
                "listen.ssl credential files must be readable and match");
        }
        silly_tls::free_context(context);
    }
    if prepared.tickets.store_file {
        return managed_file_ticket_start(prepared, config);
    }
    prepared.ticket_owner = silly_tls::silly_tls_ticket_shared_new(prepared.tickets.lifetime_seconds);
    if prepared.ticket_owner == 0 {
        return managed_ticket_error(config, config.tls_mark, "cannot establish private ticket publication");
    }
    if !managed_ticket_maintain(prepared, true) {
        managed_ticket_owner_close(prepared);
        return managed_ticket_error(config, config.tls_mark, "cannot establish initial ticket epoch");
    }
    return true;
}

fn publish_ticket_stage(owner: i64, stage: i64) -> bool {
    let published = silly_tls::silly_tls_ticket_shared_file(owner, stage) != 0;
    silly_tls::silly_tls_ticket_file_set_free(stage);
    return published;
}

fn managed_file_ticket_start(prepared: PreparedSite&, config: Config&) -> bool {
    let stage = load_ticket_file(prepared.tickets.file_path, prepared.tickets.service_uid);
    if stage == 0 {
        return managed_ticket_error(config, config.tickets.file_mark, "invalid or unavailable private ticket-file");
    }
    let deadline = managed_deadline_after(1000);
    if deadline < 0 {
        silly_tls::silly_tls_ticket_file_set_free(stage);
        return managed_ticket_error(config, config.tickets.file_mark, "cannot establish ticket-file polling deadline");
    }
    prepared.ticket_owner = silly_tls::silly_tls_ticket_shared_new(prepared.tickets.lifetime_seconds);
    if prepared.ticket_owner == 0 {
        silly_tls::silly_tls_ticket_file_set_free(stage);
        return managed_ticket_error(config, config.tls_mark, "cannot establish private ticket publication");
    }
    if !publish_ticket_stage(prepared.ticket_owner, stage) {
        managed_ticket_owner_close(prepared);
        return managed_ticket_error(config, config.tickets.file_mark, "invalid or unavailable private ticket-file");
    }
    prepared.ticket_next_file_check = deadline;
    return true;
}

fn managed_ticket_owner_close(prepared: PreparedSite&) {
    if prepared.ticket_owner != 0 {
        silly_tls::silly_tls_ticket_shared_free(prepared.ticket_owner);
        prepared.ticket_owner = 0;
    }
}

fn managed_ticket_maintain(prepared: PreparedSite&, initial: bool = false) -> bool {
    let maintained = maintain_ticket_owner(prepared.ticket_owner, prepared.tickets,
        prepared.ticket_next_file_check, initial);
    if prepared.ticket_prior_owner != 0 && prepared.ticket_prior_owner != prepared.ticket_owner {
        maintain_ticket_owner(prepared.ticket_prior_owner, prepared.ticket_prior_settings,
            prepared.ticket_prior_next_file_check, false);
    }
    return maintained;
}

fn maintain_ticket_owner(owner: i64, settings: TicketSettings, next_file_check: i64&, initial: bool) -> bool {
    if owner == 0 {
        return true;
    }
    if settings.store_file {
        let clock = silly_transport::monotonic_ms();
        if clock.status != silly_transport::IoStatus.Ready || clock.count > 9223372036854774807 {
            return false;
        }
        let now = clock.count;
        if !initial && now < next_file_check {
            return true;
        }
        next_file_check = now + 1000;
        if silly_tls::silly_tls_ticket_shared_tick_clock(owner) == 0 {
            return false;
        }
        let stage = load_ticket_file(settings.file_path, settings.service_uid);
        if stage == 0 {
            return false;
        }
        return publish_ticket_stage(owner, stage);
    }
    var state = silly_tls_rotation::RotationState {
    };
    if silly_tls::silly_tls_ticket_shared_state(owner, state) == 0 {
        return false;
    }
    let window = silly_tls_rotation::next_window(state);
    if !window.due {
        return !initial;
    }
    return silly_tls::silly_tls_ticket_shared_rotate(owner, state.start, window.start,
        window.issue_end, window.accept_end) != 0;
}

fn managed_ticket_worker_attach(path: const u8[:], prepared: PreparedSite&, fd: i32) -> bool {
    if !prepared.ticket_enabled || prepared.tls_context.handle == 0 {
        return false;
    }
    let scope = managed_ticket_scope(path, prepared);
    if silly_tls::silly_tls_ticket_attach_shared(prepared.tls_context.handle, fd, scope) == 0 {
        write_stderr("silly-server: inherited ticket publication cannot be attached\n");
        return false;
    }
    return true;
}

fn managed_ticket_receive(prepared: PreparedSite&, control: silly_transport::Descriptor) -> i64 {
    if prepared.ticket_owner == 0 && prepared.ticket_prior_owner == 0 {
        return managed_receive(control, 15000);
    }
    let deadline = managed_deadline_after(15000);
    if deadline < 0 {
        return -1;
    }
    while silly_managed_stopping() == 0 {
        let now = managed_clock_now();
        if now < 0 || now >= deadline {
            return -1;
        }
        managed_ticket_maintain(prepared);
        let received = managed_receive(control, min(100, deadline - now) as i32);
        if received != -2 {
            return received;
        }
    }
    return -1;
}

fn managed_ticket_wait(prepared: PreparedSite&, control: silly_transport::Descriptor, expected: u8) -> bool {
    return managed_ticket_receive(prepared, control) == expected;
}

fn acme_ticket_preflight_file(prepared: PreparedSite&, config: Config&) -> bool {
    if !prepared.ticket_enabled || !prepared.tickets.store_file {
        return true;
    }
    let stage = load_ticket_file(prepared.tickets.file_path, prepared.tickets.service_uid);
    if stage == 0 {
        return managed_ticket_error(config, config.tickets.file_mark, "invalid or unavailable private ticket-file");
    }
    silly_tls::silly_tls_ticket_file_set_free(stage);
    return true;
}

fn acme_ticket_start(prepared: PreparedSite&, config: Config&, directory: const u8[:], version: i64) -> bool {
    if !prepared.ticket_enabled || prepared.ticket_owner != 0 {
        return true;
    }
    let verified = prepare_acme_map(prepared, config, directory, version, true);
    if !verified.ok {
        return managed_ticket_error(config, config.acme.mark, "cannot prepare managed TLS identity map");
    }
    return managed_ticket_owner_start(prepared, config);
}
