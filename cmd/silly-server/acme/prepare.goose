namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import acme.loader;
import acme.store;
import config;
import configuration.types;
import prepare;
import tls.certificates;
import tls.tls;

fn prepare_acme_credentials(prepared: PreparedSite&, config: Config&, inherited: i64) -> PrepareResult {
    for action in config.actions {
        if action.pool < 0 && silly_acme_state_overlaps(config.acme.state_dir, action.root_path) != 0 {
            return prepare_failure_at(config, config.acme.mark,
                "acme state-dir must be separate from application file.dir roots");
        }
    }
    if config.acme.directory_ca_file.len > 0
        && silly_tls::silly_tls_managed_trust(config.acme.directory_ca_file) != 1 {
        return prepare_failure_at(config, config.acme.mark, "cannot load ACME directory HTTPS trust");
    }
    if inherited == 0 && !acme_loader_available(config.acme) {
        return prepare_failure_at(config, config.acme.mark, "ACME loader executable unavailable");
    }
    let directory = acme_namespace(config.acme);
    let root = silly_acme_private_directory(config.acme.state_dir, 0);
    let version = if prepared.acme_candidate_version >= 0 {
        prepared.acme_candidate_version
    } else {
        silly_acme_read_version(directory)
    };
    if directory.len == 0 || (root != 0 && root != -2) || version < 0 {
        return prepare_failure_at(config, config.acme.mark, "cannot inspect private ACME state");
    }
    prepared.acme_version = version;
    if version == 0 {
        prepared.acme_pending = true;
        if inherited > 0 {
            return prepare_failure_at(config, config.acme.mark, "managed certificate set is not available");
        }
    } else if !acme_valid_set(directory, config.hosts, version) {
        return prepare_failure_at(config, config.acme.mark, "invalid committed ACME credential set");
    }
    if version == 0 {
        return inspect_manual_acme_identities(config);
    }
    return prepare_acme_map(prepared, config, directory, version);
}

fn prepare_acme_map(prepared: PreparedSite&, config: Config&, directory: const u8[:], version: i64,
    validate_only: bool = false) -> PrepareResult {
    var chains: u8[..4096][8] = [[]; 8];
    var keys: u8[..4096][8] = [[]; 8];
    var names: u8[..255][8] = [[]; 8];
    var credentials: silly_tls::Certificate[..8] = [];
    var bindings: silly_tls::Binding[..8] = [];
    var default_certificate = -1;
    let set = acme_version_path(directory, version);
    for host in config.hosts {
        let index = credentials.len;
        chains[index] = host.tls_chain_path;
        keys[index] = host.tls_key_path;
        if host.acme_name.len > 0 {
            chains[index].append(str(set, "/", host.acme_name, ".crt"));
            keys[index].append(str(set, "/", host.acme_name, ".key"));
        }
        let chain = chains[index];
        let key = keys[index];
        if chain.len == 0 || key.len == 0 {
            return prepare_failure_at(config, host.mark, "missing TLS identity");
        }
        credentials.push(silly_tls::Certificate {
                chain: chains[index],
                key: keys[index],
                ..
            });
        if default_certificate < 0 {
            default_certificate = index;
        }
        if host.name.len > 0 && host.name != "*" {
            var name: u8[255] = [0; 255];
            let pattern = silly::parse_host_binding(host.name, name);
            if !pattern.valid || pattern.ip_literal {
                return prepare_failure_at(config, host.mark, "invalid TLS host binding");
            }
            if pattern.wildcard {
                names[index].append("*.");
            }
            names[index].append(name[..pattern.key_len]);
            bindings.push(silly_tls::Binding {
                    name: names[index],
                    certificate: index
                });
        }
    }
    return finish_acme_map(prepared, config, silly_tls::Certificates {
            credentials: credentials,
            bindings: bindings,
            default: default_certificate,
        }, validate_only);
}

fn finish_acme_map(prepared: PreparedSite&, config: Config&, certificates: silly_tls::Certificates,
    validate_only: bool) -> PrepareResult {
    let policy = if validate_only {
        silly_tls::Policy {
            tickets: silly_tls::Tickets.Off
        }
    } else {
        standalone_ticket_policy(config)
    };
    let context, error = silly_tls::prepare_certificates(certificates, policy);
    if context.handle == 0 {
        write_stderr(str("ACME TLS map failure field=", error.field, " index=", error.index,
            " detail=", error.detail, "\n"));
        return prepare_failure_at(config, config.acme.mark, "cannot prepare managed TLS identity map");
    }
    if validate_only {
        silly_tls::free_context(context);
    } else {
        prepared.tls_context = context;
    }
    return PrepareResult {
        ok: true,
        ..
    };
}

fn inspect_manual_acme_identities(config: Config&) -> PrepareResult {
    for host in config.hosts {
        if host.acme_name.len > 0 {
            continue;
        }
        let manual, error = silly_tls::prepare_with_policy(host.tls_chain_path, host.tls_key_path, silly_tls::Policy {
                tickets: silly_tls::Tickets.Off
            });
        if manual.handle == 0 || error.field != silly_tls::PolicyField.None {
            return prepare_failure_at(config, host.mark, "manual TLS credentials must be readable and match");
        }
        silly_tls::free_context(manual);
    }
    return PrepareResult {
        ok: true,
        ..
    };
}
