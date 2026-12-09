namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import acme.prepare;
import acme.store;
import activation;
import config;
import descriptor_budget;
import managed.supervisor;
import managed.tickets;
import prepare;
import tls.shared_tickets;
import tls.tls;

fn managed_ocsp_eligible(path: const u8[:], prepared: PreparedSite&) -> i64 {
    var enabled = false;
    for settings in prepared.ocsp_policies {
        enabled = enabled || settings.interval_seconds > 0;
    }
    if !enabled || (prepared.tls_chain_path.len == 0 && !prepared.acme.enabled) {
        return 0;
    }
    var probe = PreparedSite {
    };
    if prepared.acme.enabled {
        var config = Config {
        };
        if !load_config(path, config).ok {
            return -1;
        }
        let result = prepare_acme_map(probe, config, acme_namespace(config.acme), prepared.acme_version);
        if !result.ok {
            close_prepared_site(probe);
            return -1;
        }
    } else {
        let context, issue = silly_tls::prepare_with_policy(prepared.tls_chain_path, prepared.tls_key_path,
            silly_tls::Policy {
                tickets: silly_tls::Tickets.Off
            });
        if context.handle == 0 {
            return -1;
        }
        probe.tls_context = context;
    }
    let count = prepare_ocsp_context(probe.tls_context.handle, prepared.ocsp_policies);
    close_prepared_site(probe);
    return count;
}

fn managed_start(entry: const u8[:], path: const u8[:], prepared: PreparedSite&,
    activation: SiteActivation&, generation: Generation&) -> bool {
    var pair = silly_transport::wake_pair();
    if pair.status != silly_transport::IoStatus.Ready {
        return false;
    }
    var fds: i32[..7] = [];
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
    var ocsp = managed_ocsp_channel(path, prepared, activation.listeners.len);
    if ocsp.status != silly_transport::IoStatus.Ready && ocsp.status != silly_transport::IoStatus.Closed {
        silly_transport::close(pair.writer);
        silly_transport::close(pair.reader);
        return false;
    }
    let uses_ocsp = ocsp.status == silly_transport::IoStatus.Ready;
    if uses_ocsp {
        fds.push(ocsp.writer.fd);
        mode = if prepared.ticket_owner != 0 {
            "--internal-managed-worker-ticket-ocsp-v3"
        } else {
            "--internal-managed-worker-ocsp-v3"
        };
    }
    let pid = silly_managed_spawn(entry, path, fds, mode);
    if uses_ocsp {
        silly_transport::close(ocsp.writer);
        generation.ocsp_gate = ocsp.reader;
    }
    silly_transport::close(pair.writer);
    if pid < 0 {
        silly_transport::close(pair.reader);
        if generation.ocsp_gate.fd >= 0 {
            silly_transport::close(generation.ocsp_gate);
        }
        write_stderr(str("silly-server: replacement spawn failed (system error ", -pid, ")\n"));
        return false;
    }
    generation.pid = pid as i32;
    generation.control = pair.reader;
    return managed_candidate_ready(prepared, generation);
}

fn managed_candidate_ready(prepared: PreparedSite&, generation: Generation&) -> bool {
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
    if generation.ocsp_gate.fd >= 0 {
        let reply = managed_receive(generation.ocsp_gate, 15000);
        if reply == 'N' {
            silly_transport::close(generation.ocsp_gate);
        } else if reply != 'R' {
            return false;
        }
    }
    return true;
}

fn managed_ocsp_channel(path: const u8[:], prepared: PreparedSite&, listeners: i64) -> silly_transport::PairResult {
    let count = managed_ocsp_eligible(path, prepared);
    if count == 0 {
        return silly_transport::PairResult {
            status: silly_transport::IoStatus.Closed
        };
    }
    if count < 0 || !descriptor_startup_allowed(live_descriptor_budget(ocsp_candidate_descriptor_budget(listeners))) {
        return silly_transport::PairResult {
            status: silly_transport::IoStatus.SystemError
        };
    }
    return silly_transport::wake_pair();
}
