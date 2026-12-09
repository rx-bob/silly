namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import std;

import acme.prepare;
import config;
import configuration.ocsp;
import configuration.types;
import descriptor_budget;
import managed.supervisor;
import response_identity;
import site;
import ticket_file;
import tls.ocsp;
import tls.tls;

root struct PreparedSite {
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

fn prepare_failure(message: const u8[:], system_error: i32 = 0, offset: i64 = -1) -> PrepareResult {
    return PrepareResult {
        error: message,
        system_error: system_error,
        offset: offset,
        ..
    };
}

fn prepare_failure_at(config: Config&, mark: ConfigMark, message: const u8[:], system_error: i32 = 0) -> PrepareResult {
    var failure = prepare_failure(message, system_error, mark.offset);
    if mark.source >= 0 {
        let source = config.sources[mark.source];
        failure.source = source.path;
        failure.line = mark.line;
        failure.column = mark.column;
        failure.parent_source = source.parent_path;
        failure.parent_line = source.parent_line;
    }
    return failure;
}

fn site_options(prepared: PreparedSite&) -> silly::ServerOptions {
    let defaults = silly::ServerOptions {
    };
    var accepts_per_turn = defaults.accepts_per_turn;
    if prepared.max_connections < accepts_per_turn {
        accepts_per_turn = prepared.max_connections;
    }
    return silly::ServerOptions {
        response_identity: prepared.response_identity,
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
        ..
    };
}

fn site_options_valid_for_listeners(prepared: PreparedSite&, listener_count: i64) -> bool {
    return server_options_valid_for_listeners(site_options(prepared), listener_count);
}

fn server_options_valid_for_listeners(options: silly::ServerOptions, listener_count: i64) -> bool {
    let provider = silly::server_tls_provider(options);
    return silly::stream_poll_capacity_valid(options.connections_max, listener_count)
        && silly::valid_server_options(options)
        && silly_transport::silly_native_tls_inventory_fits(provider, options.connections_max) != 0;
}

fn static_site_options(prepared: PreparedSite&, config: Config&) -> silly::ServerOptions {
    var options = site_options(prepared);
    if config.tls_enabled {
        options.tls_provider = silly_tls::dispatch();
        options.tls_context = 1;
    }
    return options;
}

fn configured_descriptor_budget(
    options: silly::ServerOptions,
    roots: i64,
    listeners: i64,
    unix: bool,
    executor: silly::FileExecutorOptions,
    process: i64 = 0
) -> DescriptorBudget {
    if !server_options_valid_for_listeners(options, listeners) {
        return DescriptorBudget {
        };
    }
    return descriptor_budget(roots, options.connections_max, listeners, unix, executor, process);
}

fn prepare_descriptor_budget(prepared: PreparedSite&, config: Config&, live: bool,
    inherited: i64 = 0) -> PrepareResult {
    let unix = config.listen_kind == ListenKind.Unix;
    let listeners = listener_budget(unix, config.has_address, config.address);
    var budget = configured_descriptor_budget(static_site_options(prepared, config), config.actions.len,
        listeners, unix, prepared.executor_options, process_descriptor_count(config.pid_path.len > 0)
        + ocsp_descriptor_count(prepared.ocsp_count, prepared.ocsp_updaters));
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
            var failure = prepare_failure_at(config, config.max_connections_mark, descriptor_stage_text(decision.stage),
                decision.error as i32);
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

fn prepare_resources(prepared: PreparedSite&, config: Config&, inherited: i64) -> PrepareResult {
    for action in config.actions {
        let opened = silly::open_file_root(action.root_path);
        if !opened.ok {
            return prepare_failure_at(config, action.mark, "cannot open file.dir as a directory", opened.error);
        }
        var mount = silly::FileMount {
            extension_start: action.extension_start,
            extension_count: action.extension_count,
            root: opened.root,
            directory_policy: action.directory_policy,
        };
        prepared.app.mounts.push(mount);
        prepared.owns_roots = true;
        if !silly::valid_file_mount(mount) {
            return prepare_failure_at(config, action.mark, "invalid static file mount settings");
        }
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

fn apply_header_rewrites(router: silly::Router<Route>&, config: Config&, start: i64, count: i64) -> ConfigMark {
    var failing = ConfigMark {
    };
    for offset in count {
        let rule = config.header_rewrites[start + offset];
        if rule.operation == silly::HeaderRewrite.UnsetUnless {
            var names: const u8[:][..] = [];
            for index in rule.names_count {
                let operand = config.header_names[rule.names_start + index];
                names.push(config.header_bytes[operand.start..operand.start + operand.bytes]);
            }
            router.retain_headers(names[..], rule.phase);
        } else {
            let operand = config.header_names[rule.names_start];
            let name = config.header_bytes[operand.start..operand.start + operand.bytes];
            if rule.operation == silly::HeaderRewrite.Unset {
                router.remove_header(name, rule.phase);
            } else {
                let value = config.header_bytes[rule.value_start..rule.value_start + rule.value_bytes];
                router.rewrite_header(rule.operation, name, value, rule.phase);
            }
        }
        if router.issue.error != silly::RouteError.None {
            failing = rule.mark;
            break;
        }
    }
    return failing;
}

fn configure_routes(router: silly::Router<Route>&, config: Config&) -> ConfigMark {
    var failing = ConfigMark {
    };
    failing = apply_header_rewrites(router, config, config.global_header_start, config.global_header_count);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    for index in config.hosts.len {
        let host = config.hosts[index];
        let name = str("site", index);
        router.host(name) {
            scope =>
            failing = apply_header_rewrites(scope, config, host.header_start, host.header_count);
            if scope.issue.error == silly::RouteError.None {
                for path in config.paths[host.path_start..host.path_start + host.path_count] {
                    var actions: Route[..64] = [];
                    for index in path.action_count {
                        actions.push(path.action_start + index);
                    }
                    if path.header_count > 0 {
                        scope.scope(path.prefix) {
                            path_scope => {
                                failing = apply_header_rewrites(path_scope, config, path.header_start, path.header_count);
                                if path_scope.issue.error == silly::RouteError.None {
                                    path_scope.prefix("", actions);
                                }
                            }
                        }
                    } else {
                        scope.prefix(path.prefix, actions);
                    }
                    if scope.issue.error != silly::RouteError.None {
                        failing = path.mark;
                        break;
                    }
                }
            }
        };
        if router.issue.error != silly::RouteError.None {
            return failing;
        }
        router.bind_host(0, name, host.name);
        if router.issue.error != silly::RouteError.None {
            return host.mark;
        }
    }
    router.bind_default_host(0, "site0");
    return failing;
}

fn prepare_settings(prepared: PreparedSite&, config: Config&) {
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
    prepared.ticket_enabled = config.tls_enabled && config.tickets.enabled;
    prepared.acme = config.acme;
    for host in config.hosts {
        if host.acme_name.len > 0 {
            prepared.acme_names.append(str(host.acme_name.len, ":", host.acme_name));
        }
    }
    prepared.listen_kind = config.listen_kind;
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
            if result.ok && prepared.ocsp_count > 0 {
                result = prepare_descriptor_budget(prepared, config, live, inherited);
            }
            if result.ok {
                prepared.extensions.append(config.extensions);
            }
        }
    }
    if !result.ok {
        let closed = close_prepared_site(prepared);
        if !closed {
            result = prepare_failure("failed to release partially prepared site");
        }
    }
    return plan,
    result;
}

fn close_prepared_site(site: PreparedSite&) -> bool {
    if site.ocsp_gate.fd >= 0 {
        silly_transport::close(site.ocsp_gate);
    }
    if site.tls_context.handle != 0 {
        silly_tls::free_context(site.tls_context);
    }
    var success = true;
    if site.owns_roots {
        for i in site.app.mounts.len {
            let result = silly::close_file_root(site.app.mounts[i].root);
            success = success && result.ok;
        }
    }
    site.owns_roots = false;
    return success;
}

fn standalone_ticket_policy(config: Config&) -> silly_tls::Policy {
    if !config.tickets.enabled {
        return silly_tls::Policy {
            tickets: silly_tls::Tickets.Off,
            max_tickets: config.max_tickets
        };
    }
    return silly_tls::Policy {
        tickets: silly_tls::Tickets.Internal {
            lifetime_seconds: config.tickets.lifetime_seconds
        },
        max_tickets: config.max_tickets
    };
}

fn prepare_ticket_file(prepared: PreparedSite&, config: Config&) -> PrepareResult {
    if !prepared.ticket_enabled || !config.tickets.store_file || prepared.ticket_inherited {
        return PrepareResult {
            ok: true
        };
    }
    if !prepared.ticket_test {
        return prepare_failure_at(config, config.tickets.file_mark, "file ticket-store requires managed mode");
    }
    let stage = load_ticket_file(config.tickets.file_path, prepared.tickets.service_uid);
    if stage == 0 {
        return prepare_failure_at(config, config.tickets.file_mark, "invalid or unavailable private ticket-file");
    }
    silly_tls::silly_tls_ticket_file_set_free(stage);
    return PrepareResult {
        ok: true
    };
}

fn prepare_ocsp_context(context: i64, policies: OcspSettings[:]) -> i64 {
    var flags: i64[..8] = [];
    var enabled = false;
    for settings in policies {
        let flag = ocsp_policy_flag(settings);
        flags.push(flag);
        enabled = enabled || flag != 0;
    }
    if !enabled {
        return 0;
    }
    return silly_tls::silly_tls_ocsp_context_prepare_policies(context, flags);
}
