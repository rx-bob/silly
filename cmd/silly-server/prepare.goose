namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import config;
import site;
import tls.tls;

struct PreparedSite {
    config: Config = Config {
    },
    mount: silly::FileMount = silly::FileMount {
    },
    tls_context: silly_tls::Context = silly_tls::Context {
    },
    owns_root: bool = false,
}

struct PrepareResult {
    ok: bool = false,
    error: const u8[:] = "",
    system_error: i32 = 0,
    offset: i64 = -1,
}

fn prepare_failure(message: const u8[:], system_error: i32 = 0, offset: i64 = -1) -> PrepareResult {
    return PrepareResult {
        error: message,
        system_error: system_error,
        offset: offset,
        ..
    };
}

fn site_options(prepared: PreparedSite&) -> silly::ServerOptions {
    return silly::ServerOptions {
        tls_provider: if prepared.tls_context.handle != 0 {
            silly_tls::dispatch()
        } else {
            0
        },
        tls_context: prepared.tls_context.handle,
        address: prepared.config.address,
        port: prepared.config.port,
        ..
    };
}

fn prepare_resources(path: const u8[:], prepared: PreparedSite&) -> PrepareResult {
    let loaded = load_config(path);
    if !loaded.ok {
        return prepare_failure(loaded.error, 0, loaded.offset);
    }
    prepared.config = loaded.config;
    let opened = silly::open_file_root(prepared.config.root_path);
    if !opened.ok {
        return prepare_failure("cannot open hosts.*.paths./.file.dir as a directory", opened.error);
    }
    prepared.mount.root = opened.root;
    prepared.owns_root = true;
    if !silly::valid_file_mount(prepared.mount) {
        return prepare_failure("invalid static file mount settings");
    }
    if prepared.config.tls_enabled {
        prepared.tls_context = silly_tls::prepare(prepared.config.tls_chain_path, prepared.config.tls_key_path);
        if prepared.tls_context.handle == 0 {
            return prepare_failure("listen.ssl certificate-file and key-file must be readable and match");
        }
    }
    if !silly::valid_server_options(site_options(prepared)) {
        return prepare_failure("invalid listen settings");
    }
    return PrepareResult {
        ok: true,
        ..
    };
}

fn configure_routes(router: silly::Router<Route>&, host: u8[:]) {
    router.host("site") {
        scope =>
        scope.policy = silly::RoutePolicy {
            head_from_get: true,
            automatic_options: true,
            method_not_allowed: true,
        };
        scope.get("/*path", Route.Static);
        scope.head("/*path", Route.Static);
    };
    router.bind_host(0, "site", host);
    router.bind_default_host(0, "site");
}

fn prepare_site(path: const u8[:], prepared: PreparedSite&,
    router: silly::Router<Route>&) -> silly::RoutePlan<Route>, PrepareResult {
    var result = prepare_resources(path, prepared);
    if result.ok {
        configure_routes(router, prepared.config.host);
    }
    let plan = silly::prepare(router);
    if result.ok && plan.issue.error != silly::RouteError.None {
        result = prepare_failure("hosts key does not identify a valid host or route");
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
    if site.owns_root {
        let result = silly::close_file_root(site.mount.root);
        site.owns_root = false;
        return result.ok;
    }
    return true;
}
