namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import std;

import config;
import configuration.types;
import descriptor_budget;
import site;
import tls.tls;

root struct PreparedSite {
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

fn prepare_resources(prepared: PreparedSite&, config: Config&) -> PrepareResult {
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
    if config.tls_enabled {
        prepared.tls_context = silly_tls::prepare(config.tls_chain_path, config.tls_key_path);
        if prepared.tls_context.handle == 0 {
            return prepare_failure_at(config, config.tls_mark,
                "listen.ssl credential files must be readable and match");
        }
    }
    let listeners = listener_budget(config.listen_kind == ListenKind.Unix, config.has_address, config.address);
    if !site_options_valid_for_listeners(prepared, listeners) {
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
    router: silly::Router<Route>&, live: bool = false, inherited: i64 = 0) -> silly::RoutePlan<Route>, PrepareResult {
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
            if result.ok {
                result = prepare_resources(prepared, config);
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
    return plan, result;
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
