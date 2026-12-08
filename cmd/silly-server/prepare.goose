namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import std;

import acme.loader;
import acme.store;
import config;
import configuration.types;
import descriptor_budget;
import managed.supervisor;
import site;
import tls.certificates;
import tls.tls;

root struct PreparedSite {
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
        listeners, unix, prepared.executor_options, process_descriptor_count(config.pid_path.len > 0));
    if inherited > 0 {
        budget = managed_worker_descriptor_budget(budget, listeners, unix, config.pid_path.len > 0);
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
    if config.acme.enabled {
        let checked = prepare_acme_credentials(prepared, config, inherited);
        if !checked.ok {
            return checked;
        }
    } else if config.tls_enabled {
        prepared.tls_context = silly_tls::prepare(config.tls_chain_path, config.tls_key_path);
        if prepared.tls_context.handle == 0 {
            return prepare_failure_at(config, config.tls_mark,
                "listen.ssl credential files must be readable and match");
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

fn configure_routes(router: silly::Router<Route>&, config: Config&) -> ConfigMark {
    var failing = ConfigMark {
    };
    for index in config.hosts.len {
        let host = config.hosts[index];
        let name = str("site", index);
        router.host(name) {
            scope =>
            for path in config.paths[host.path_start..host.path_start + host.path_count] {
                var actions: Route[..64] = [];
                for index in path.action_count {
                    actions.push(path.action_start + index);
                }
                scope.prefix(path.prefix, actions);
                if scope.issue.error != silly::RouteError.None {
                    failing = path.mark;
                    break;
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

fn prepare_acme_credentials(prepared: PreparedSite&, config: Config&, inherited: i64) -> PrepareResult {
    for action in config.actions {
        if silly_acme_state_overlaps(config.acme.state_dir, action.root_path) != 0 {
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

fn prepare_acme_map(prepared: PreparedSite&, config: Config&, directory: const u8[:], version: i64) -> PrepareResult {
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
    let context, error = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials,
            bindings: bindings,
            default: default_certificate,
        }, silly_tls::Policy {
        });
    if context.handle == 0 {
        write_stderr(str("ACME TLS map failure field=", error.field, " index=", error.index,
            " detail=", error.detail, "\n"));
        return prepare_failure_at(config, config.acme.mark, "cannot prepare managed TLS identity map");
    }
    prepared.tls_context = context;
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
        let manual = silly_tls::prepare(host.tls_chain_path, host.tls_key_path);
        if manual.handle == 0 {
            return prepare_failure_at(config, host.mark, "manual TLS credentials must be readable and match");
        }
        silly_tls::free_context(manual);
    }
    return PrepareResult {
        ok: true,
        ..
    };
}
