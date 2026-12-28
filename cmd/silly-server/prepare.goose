namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import std;

import acme.prepare;
import backends.resources;
import config;
import configuration.custom_handler.compile;
import configuration.custom_handler.runtime;
import configuration.fastcgi.runtime;
import configuration.fastcgi.spawn_manager;
import configuration.ocsp;
import configuration.types;
import descriptor_budget;
import managed.supervisor;
import ocsp.prepare;
import prepare_routes;
import prepare_settings;
import response_identity;
import site;
import ticket_file;
import tls.ocsp;
import tls.tls;

root struct PreparedSite {
    site_actions: SiteAction[>..] = [],
    backend_pools: BackendPoolConfig[>..] = [],
    backend_members: BackendMemberConfig[>..] = [],
    backend_bytes: u8[>..] = [],
    proxy_actions: i64 = 0,
    fastcgi_spawns: FastCgiSpawnConfig[>..] = [],
    fastcgi_spawn_endpoint_ids: i64[>..] = [],
    fastcgi_spawn_mgr: FastCgiSpawnManager = FastCgiSpawnManager {
    },
    tunnel_enabled: bool = false,
    tunnel_io_timeout_ms: i64 = 30000,
    proxy_header_commands: silly::HeaderRewriteCommand[>..] = [],
    proxy_header_bytes: u8[>..] = [],
    tickets: TicketSettings = TicketSettings {
    },
    ocsp_gate: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    ocsp_policies: OcspSettings[..8] = [],
    ocsp_count: i64 = 0,
    ocsp_updaters: i64 = 10,
    ocsp: OcspSettings = OcspSettings {
    },
    ocsp_origin: PrepareResult = PrepareResult {
    },
    max_tickets: i64 = 4,
    ticket_enabled: bool = false,
    ticket_inherited: bool = false,
    ticket_test: bool = false,
    ticket_owner: i64 = 0,
    ticket_next_file_check: i64 = 0,
    ticket_prior_owner: i64 = 0,
    ticket_prior_settings: TicketSettings = TicketSettings {
    },
    ticket_prior_next_file_check: i64 = 0,
    acme: AcmeConfig = AcmeConfig {
    },
    acme_names: u8[>..] = [],
    acme_pending: bool = false,
    acme_version: i64 = 0,
    acme_candidate_version: i64 = -1,
    listen_kind: ListenKind = ListenKind.Tcp,
    quic_enabled: bool = false,
    docroot_path: u8[..256] = [],
    http3: Http3Settings = Http3Settings {
    },
    proxy_protocol: bool = false,
    unix_path: u8[..UNIX_PATH_STORAGE] = [],
    unix_owner: u8[..ACCOUNT_NAME_BYTES_MAX] = [],
    unix_group: u8[..ACCOUNT_NAME_BYTES_MAX] = [],
    unix_permission: i32 = -1,
    error_log: u8[..4096] = [],
    pid_path: u8[..4096] = [],
    pid_origin: PrepareResult = PrepareResult {
    },
    crash_path: u8[..4096] = [],
    crash_origin: PrepareResult = PrepareResult {
    },
    crash_wait: bool = false,
    crash_wait_origin: PrepareResult = PrepareResult {
    },
    user_name: u8[..ACCOUNT_NAME_BYTES_MAX] = [],
    user_origin: PrepareResult = PrepareResult {
    },
    capabilities_explicit: bool = false,
    retain_bind_service: bool = false,
    capabilities_origin: PrepareResult = PrepareResult {
    },
    unix_path_origin: PrepareResult = PrepareResult {
    },
    unix_owner_origin: PrepareResult = PrepareResult {
    },
    unix_group_origin: PrepareResult = PrepareResult {
    },
    unix_permission_origin: PrepareResult = PrepareResult {
    },
    address: u8[..255] = [],
    has_address: bool = false,
    max_connections: i64 = default_connections_max(),
    executor_options: silly::FileExecutorOptions = standalone_executor_options(),
    response_identity: silly::ResponseIdentityOptions = silly::ResponseIdentityOptions {
    },
    max_connections_mark: PrepareResult = PrepareResult {
    },
    tls_chain_path: u8[..4096] = [],
    tls_key_path: u8[..4096] = [],
    listen_origin: PrepareResult = PrepareResult {
    },
    port: i32 = 0,
    tls_context: silly_tls::Context = silly_tls::Context {
    },
    owns_roots: bool = false,
    app: SiteApp = SiteApp {
    },
    extensions: silly::StaticExtension[>..] = [],
    ext_maps: CompiledExtensionSpan[>..] = [],
    ext_entries: silly::ExtensionHandlerEntry[>..] = [],
    ext_env_rules: silly::ExtensionEnvRule[>..] = [],
    ext_env_bytes: u8[>..] = [],
    mount_ext_map_ids: i64[>..] = [],
    mime_maps: CompiledMimeSpan[>..] = [],
    mime_entries: silly::MimeEntry[>..] = [],
    index_lists: CompiledIndexSpan[>..] = [],
    index_entries: silly::IndexEntry[>..] = [],
}
struct PrepareResult {
    ok: bool = false,
    descriptor_failure: bool = false,
    descriptor_connections: i64 = 0,
    descriptor_decision: DescriptorDecision = DescriptorDecision {
    },
    error: const u8[:] = "",
    system_error: i32 = 0,
    offset: i64 = -1,
    source: u8[..4096] = [],
    line: i64 = 0,
    column: i64 = 0,
    parent_source: u8[..4096] = [],
    parent_line: i64 = 0,
}
fn site_options(prepared: PreparedSite&, quic_port: i64 = 0) -> silly::ServerOptions {
    let defaults = silly::ServerOptions {
    };
    var accepts_per_turn = defaults.accepts_per_turn;
    if prepared.max_connections < accepts_per_turn {
        accepts_per_turn = prepared.max_connections;
    }
    var options = silly::ServerOptions {
        response_identity: prepared.response_identity,
        listener_proxy_protocol: [prepared.proxy_protocol; 4],
        tls_provider: if prepared.tls_context.handle != 0 {
            silly_tls::dispatch()
        } else {
            0
        },
        tls_context: prepared.tls_context.handle,
        address: prepared.address,
        port: prepared.port,
        connections_max: prepared.max_connections,
        accepts_per_turn: accepts_per_turn,
        http3_config: if prepared.quic_enabled && prepared.http3.alt_svc {
            if quic_port > 0 {
                quic_port
            } else {
                prepared.port
            }
        } else {
            0
        },
        ..
    };
    configure_site_protocols(options, prepared.proxy_actions > 0, prepared.tls_context.handle != 0,
        prepared.tunnel_enabled, prepared.tunnel_io_timeout_ms);
    return options;
}

fn site_options_valid_for_listeners(prepared: PreparedSite&, listener_count: i64) -> bool {
    return server_options_valid_for_listeners(site_options(prepared), listener_count);
}

fn static_site_options(prepared: PreparedSite&, config: Config&) -> silly::ServerOptions {
    var options = site_options(prepared);
    if config.tls_enabled {
        options.tls_provider = silly_tls::dispatch();
        options.tls_context = 1;
        configure_site_protocols(options, prepared.proxy_actions > 0, true,
            prepared.tunnel_enabled, prepared.tunnel_io_timeout_ms);
    }
    return options;
}

fn prepare_descriptor_budget(prepared: PreparedSite&, config: Config&, live: bool,
    inherited: i64 = 0) -> PrepareResult {
        let unix = config.listen_kind == ListenKind.Unix;
        let listeners = listener_budget(unix, config.has_address, config.address);
        let roots = config.actions.len - config.proxy_actions - config.status_actions - config.redirect_actions;
        let site_opts = static_site_options(prepared, config);
        let proc_count = process_descriptor_count(config.pid_path.len > 0)
            + ocsp_descriptor_count(prepared.ocsp_count, prepared.ocsp_updaters)
            + backend_descriptor_count(config)
            + fastcgi_descriptor_count(config.fastcgi_endpoints.len, config.fastcgi_spawns.len)
            + (if site_opts.tunnel.enabled {
                site_opts.tunnel.max_tunnels
            } else {
                0
            });
        var budget = configured_descriptor_budget(site_opts, roots,
            listeners, unix, prepared.executor_options, proc_count);
        if config.quic_enabled && budget.valid {
            budget = descriptor_budget(roots, site_opts.connections_max, listeners, unix,
                prepared.executor_options, proc_count + 1 + 2 * config.http3.num_quic_threads);
        }
        if inherited > 0 {
            budget = managed_worker_descriptor_budget(budget, listeners, unix, config.pid_path.len > 0,
                prepared.ticket_inherited);
        }
        if !budget.valid {
            return prepare_failure_at(config, config.max_connections_mark,
                "max-connections exceeds application or poll capacity");
        }
        if live {
            let decision = live_descriptor_budget(budget);
            if !descriptor_startup_allowed(decision) {
                var failure = prepare_failure_at(config, config.max_connections_mark,
                    descriptor_stage_text(decision.stage), decision.error as i32);
                failure.descriptor_failure = true;
                failure.descriptor_connections = config.max_connections;
                failure.descriptor_decision = decision;
                return failure;
            }
        }
        return PrepareResult {
            ok: true,
            ..
        };
    }

fn prepare_file_mounts(prepared: PreparedSite&, config: Config&) -> PrepareResult {
    for action_idx in config.actions.len {
        let action = config.actions[action_idx];
        if action.pool >= 0 || action.kind == ActionKind.Status || action.kind == ActionKind.Prometheus
            || action.kind == ActionKind.Redirect
            || action.kind == ActionKind.FastCgi {
                if config.proxy_actions == 0 || action.kind == ActionKind.FastCgi {
                    prepared.app.mounts.push(silly::FileMount {
                    });
                    prepared.mount_ext_map_ids.push(-1);
                    var empty_root: u8[..512] = [];
                    prepared.app.mount_root_paths.push(empty_root);
                    prepared.app.mount_action_ids.push(action_idx);
                }
                continue;
        }
        let opened = silly::open_file_root(action.root_path);
        if !opened.ok {
            return prepare_failure_at(config, action.mark, "cannot open file.dir as a directory", opened.error);
        }
        var mount = silly::FileMount {
            extension_start: action.extension_start,
            extension_count: action.extension_count,
            mime_map_id: action.mime_map_id,
            index_list_id: action.index_list_id,
            root: opened.root,
            directory_policy: action.directory_policy,
            gzip: action.send_compressed,
            sidecar_policy: action.send_compressed_policy,
        };
        prepared.app.mounts.push(mount);
        prepared.mount_ext_map_ids.push(action.ext_map_id);
        var root_copy: u8[..512] = [];
        if action.root_path.len <= 512 {
            root_copy.append(action.root_path[..]);
        }
        prepared.app.mount_root_paths.push(root_copy);
        prepared.app.mount_action_ids.push(action_idx);
        h3_capture_docroot(prepared.docroot_path, action.root_path);
        prepared.owns_roots = true;
        if !silly::valid_file_mount(mount) {
            return prepare_failure_at(config, action.mark, "invalid static file mount settings");
        }
    }
    return PrepareResult {
        ok: true,
        ..
    };
}

fn prepare_resources(prepared: PreparedSite&, config: Config&, inherited: i64) -> PrepareResult {
    if config.proxy_actions > 0 {
        prepare_proxy_routes(prepared, config);
        prepared.backend_pools.append(config.backend_pools);
        prepared.backend_members.append(config.backend_members);
        prepared.backend_bytes.append(config.backend_bytes);
    }
    let mounted = prepare_file_mounts(prepared, config);
    if !mounted.ok {
        return mounted;
    }
    let tickets_checked = prepare_ticket_file(prepared, config);
    if !tickets_checked.ok {
        return tickets_checked;
    }
    if config.acme.enabled {
        let checked = prepare_acme_credentials(prepared, config, inherited);
        if !checked.ok {
            return checked;
        }
    } else if config.tls_enabled {
        let context, error = silly_tls::prepare_with_policy(config.tls_chain_path, config.tls_key_path,
            standalone_ticket_policy(config));
        prepared.tls_context = context;
        if context.handle == 0 || error.field != silly_tls::PolicyField.None {
            return prepare_failure_at(config, config.tls_mark,
                "listen.ssl credential files must be readable and match");
        }
    }
    if prepared.tls_context.handle != 0 {
        prepared.ocsp_count = prepare_ocsp_context(prepared.tls_context.handle, prepared.ocsp_policies);
        if prepared.ocsp_count < 0 {
            return prepare_failure_at(config, config.ocsp.mark, "OCSP preparation failed");
        }
    }
    let listeners = listener_budget(config.listen_kind == ListenKind.Unix, config.has_address, config.address);
    if !server_options_valid_for_listeners(static_site_options(prepared, config), listeners) {
        return prepare_failure_at(config, config.max_connections_mark,
            "max-connections exceeds application or poll capacity");
    }
    return PrepareResult {
        ok: true,
        ..
    };
}

fn prepare_runtime_settings(prepared: PreparedSite&, config: Config&) {
    prepared.listen_kind = config.listen_kind;
    prepared.proxy_protocol = config.proxy_protocol;
    prepared.unix_path = config.unix_path;
    prepared.unix_owner = config.unix_owner;
    prepared.unix_group = config.unix_group;
    prepared.unix_permission = config.unix_permission;
    prepared.error_log = config.error_log;
    prepared.pid_path = config.pid_path;
    prepared.pid_origin = prepare_failure_at(config, config.pid_mark, "");
    prepared.crash_path = config.crash_path;
    prepared.crash_origin = prepare_failure_at(config, config.crash_mark, "");
    prepared.crash_wait = config.crash_wait;
    prepared.crash_wait_origin = prepare_failure_at(config, config.crash_wait_mark, "");
    prepared.user_name = config.user_name;
    prepared.user_origin = prepare_failure_at(config, config.user_mark, "");
    prepared.capabilities_explicit = config.capabilities_explicit;
    prepared.retain_bind_service = config.retain_bind_service;
    prepared.capabilities_origin = prepare_failure_at(config, config.capabilities_mark, "");
    if config.listen_kind == ListenKind.Unix {
        prepared.unix_path_origin = prepare_failure_at(config, config.unix_path_mark, "");
        prepared.unix_owner_origin = prepare_failure_at(config, config.unix_owner_mark, "");
        prepared.unix_group_origin = prepare_failure_at(config, config.unix_group_mark, "");
        prepared.unix_permission_origin = prepare_failure_at(config, config.unix_permission_mark, "");
    }
    prepared.address = config.address;
    prepared.has_address = config.has_address;
    prepared.max_connections = config.max_connections;
    prepared.max_connections_mark = prepare_failure_at(config, config.max_connections_mark, "");
    prepared.tls_chain_path = config.tls_chain_path;
    prepared.tls_key_path = config.tls_key_path;
    prepared.listen_origin = prepare_failure_at(config, config.listen_mark, "");
    prepared.port = config.port;
    prepared.quic_enabled = config.quic_enabled;
    prepared.http3 = config.http3;
}

fn prepare_settings(prepared: PreparedSite&, config: Config&) {
    prepared.proxy_actions = config.proxy_actions;
    var tunnel_enabled = false;
    var tunnel_io_timeout_ms: i64 = 0;
    for action in config.actions {
        if action.pool >= 0 && action.tunnel {
            tunnel_enabled = true;
            if action.tunnel_io_timeout_ms > tunnel_io_timeout_ms {
                tunnel_io_timeout_ms = action.tunnel_io_timeout_ms;
            }
        }
    }
    prepared.tunnel_enabled = tunnel_enabled;
    prepared.tunnel_io_timeout_ms = if tunnel_io_timeout_ms > 0 {
        tunnel_io_timeout_ms
    } else {
        30000
    };
    prepared.response_identity = prepared_response_identity(config);
    prepared.tickets = config.tickets;
    if config.tls_enabled && config.tickets.enabled && config.tickets.store_file {
        prepared.tickets.service_uid = ticket_file_service_uid(config.user_name);
    }
    prepared.ocsp_updaters = config.ocsp_updaters;
    prepared.ocsp = config.ocsp;
    if config.tls_enabled {
        if config.acme.enabled {
            for host in config.hosts {
                prepared.ocsp_policies.push(host.ocsp);
            }
        } else {
            prepared.ocsp_policies.push(config.ocsp);
        }
    }
    prepared.ocsp_origin = prepare_failure_at(config, config.ocsp.mark, "");
    prepared.max_tickets = config.max_tickets;
    prepared.ticket_enabled = (config.tls_enabled || config.quic_enabled) && config.tickets.enabled;
    prepared.acme = config.acme;
    for host in config.hosts {
        if host.acme_name.len > 0 {
            prepared.acme_names.append(str(host.acme_name.len, ":", host.acme_name));
        }
    }
    prepare_runtime_settings(prepared, config);
}

fn prepare_site(path: const u8[:], prepared: PreparedSite&,
    router: silly::Router<Route>&, live: bool = false, inherited: i64 = 0,
    control: silly_transport::Descriptor = silly_transport::Descriptor {
    }) -> silly::RoutePlan<Route>, PrepareResult {
        var config = Config {
        };
        let loaded = load_config(path, config);
        var result = PrepareResult {
        };
        var mark = ConfigMark {
        };
        if loaded.ok {
            prepare_settings(prepared, config);
            mark = configure_routes(router, config);
        } else {
            result = PrepareResult {
                error: loaded.error,
                offset: loaded.offset,
                source: loaded.source,
                line: loaded.line,
                column: loaded.column,
                parent_source: loaded.parent_source,
                parent_line: loaded.parent_line,
            };
        }
        let plan = silly::prepare(router);
        if loaded.ok {
            if plan.issue.error != silly::RouteError.None {
                result = prepare_failure_at(config, mark, "hosts key does not identify a valid host or route");
            } else {
                result = prepare_descriptor_budget(prepared, config, live, inherited);
                if result.ok && inherited > 0 && config.acme.enabled {
                    prepared.acme_candidate_version = managed_candidate_version(control);
                    if prepared.acme_candidate_version <= 0 {
                        result = prepare_failure("invalid pinned ACME candidate version");
                    }
                }
                if result.ok {
                    result = prepare_resources(prepared, config, inherited);
                }
                if result.ok && config.fastcgi_endpoints.len > 0 {
                    result = prepare_fastcgi_endpoints(prepared, config);
                }
                if result.ok && prepared.ocsp_count > 0 {
                    result = prepare_descriptor_budget(prepared, config, live, inherited);
                }
                if result.ok {
                    copy_ext(config, prepared.extensions, prepared.mime_maps, prepared.mime_entries);
                    copy_ext_maps(config, prepared.ext_maps, prepared.ext_entries, prepared.ext_env_rules,
                        prepared.ext_env_bytes);
                    prepared.index_lists.append(config.index_lists);
                    prepared.index_entries.append(config.index_entries);
                }
            }
        }
        if !result.ok && !close_prepared_site(prepared) {
            result = prepare_failure("failed to release partially prepared site");
        }
        return plan,
        result;
    }

fn close_prepared_site(site: PreparedSite&) -> bool {
    stop_prepared_fastcgi_spawns(site);
    if site.ocsp_gate.fd >= 0 {
        silly_transport::close(site.ocsp_gate);
    }
    if site.tls_context.handle != 0 {
        silly_tls::free_context(site.tls_context);
    }
    var success = true;
    if site.owns_roots {
        for i in site.app.mounts.len {
            if site.app.mounts[i].root.fd >= 0 {
                let result = silly::close_file_root(site.app.mounts[i].root);
                success = success && result.ok;
            }
        }
    }
    site.owns_roots = false;
    return success;
}
