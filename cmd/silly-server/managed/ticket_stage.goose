namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import acme.store;
import activation;
import config;
import descriptor_budget;
import managed.supervisor;
import managed.tickets;
import prepare;
import tls.shared_tickets;

fn ticket_policy_equal(active: PreparedSite&, next: PreparedSite&) -> bool {
    if active.ticket_enabled != next.ticket_enabled {
        return false;
    }
    if !active.ticket_enabled {
        return true;
    }
    return active.tickets.lifetime_seconds == next.tickets.lifetime_seconds
        && active.max_tickets == next.max_tickets && active.tickets.store_file == next.tickets.store_file
        && active.tickets.service_uid == next.tickets.service_uid
        && active.tickets.file_path == next.tickets.file_path
        && active.listen_kind == next.listen_kind && active.has_address == next.has_address
        && active.address == next.address && active.port == next.port && active.unix_path == next.unix_path;
}

fn stage_ticket_candidate(path: const u8[:], active: PreparedSite&, next: PreparedSite&,
    activation: SiteActivation&) -> bool {
    var config = Config {
    };
    let loaded = load_config(path, config);
    if !loaded.ok {
        if loaded.source.len > 0 {
            write_stderr(str(loaded.source, ":", loaded.line, ":", loaded.column, ": ", loaded.error, "\n"));
        } else {
            write_stderr(str(path, ": ", loaded.error, "\n"));
        }
        return false;
    }
    prepare_settings(next, config);
    next.acme_version = active.acme_version;
    if managed_settings(active, false) != managed_settings(next, false) {
        write_stderr("silly-server: candidate master settings differ; restart required\n");
        return false;
    }
    if ticket_policy_equal(active, next) {
        next.ticket_owner = active.ticket_owner;
        next.ticket_next_file_check = active.ticket_next_file_check;
        return true;
    }
    next.ticket_prior_owner = active.ticket_owner;
    next.ticket_prior_settings = active.tickets;
    next.ticket_prior_next_file_check = active.ticket_next_file_check;
    if !next.ticket_enabled {
        return true;
    }
    let budget = ticket_candidate_descriptor_budget(activation.listeners.len);
    if !descriptor_startup_allowed(live_descriptor_budget(budget)) {
        write_stderr("silly-server: candidate ticket publication descriptor budget unavailable\n");
        return false;
    }
    if next.acme.enabled {
        return acme_ticket_start(next, config, acme_namespace(config.acme), next.acme_version);
    }
    return managed_ticket_owner_start(next, config);
}

fn abort_ticket_candidate(active: PreparedSite&, next: PreparedSite&) {
    if next.ticket_owner == active.ticket_owner {
        active.ticket_next_file_check = next.ticket_next_file_check;
    } else {
        if next.ticket_prior_owner == active.ticket_owner {
            active.ticket_next_file_check = next.ticket_prior_next_file_check;
        }
        managed_ticket_owner_close(next);
    }
}

fn commit_ticket_candidate(active: PreparedSite&, next: PreparedSite&, draining: Generation&) {
    let old_owner = active.ticket_owner;
    if old_owner != 0 && old_owner != next.ticket_owner {
        if draining.pid > 0 {
            draining.retired_ticket_owner = old_owner;
        } else {
            silly_tls::silly_tls_ticket_shared_free(old_owner);
        }
    }
    active.listen_kind = next.listen_kind;
    active.has_address = next.has_address;
    active.address = next.address;
    active.port = next.port;
    active.unix_path = next.unix_path;
    active.tickets = next.tickets;
    active.max_tickets = next.max_tickets;
    active.ticket_enabled = next.ticket_enabled;
    active.ocsp = next.ocsp;
    active.ocsp_policies = next.ocsp_policies;
    active.ocsp_updaters = next.ocsp_updaters;
    active.ticket_owner = next.ticket_owner;
    active.ticket_next_file_check = next.ticket_next_file_check;
    next.ticket_owner = 0;
}
