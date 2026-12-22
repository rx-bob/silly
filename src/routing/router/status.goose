namespace silly;

import std;

import src.observability.prometheus.options;
import src.observability.status.options;
import src.routing.router.router;

fn status<R>(router: Router<R>&, path: u8[:], action: R, options: StatusOptions = StatusOptions {
    }) {
    if !route_registration_ready(router, "GET", path, RouteOptions {
        }) {
        return;
    }
    if !route_path_syntax(path) {
        route_fail(router, RouteError.InvalidPath);
        return;
    }
    if options.modules <= 0 || options.modules > STATUS_ALL || router.current_execution != ExecutionClass.Inline {
        route_fail(router, RouteError.UnsupportedOptions);
        return;
    }
    let base = if path[path.len - 1] == '/' {
        path[..path.len - 1]
    } else {
        path
    };
    var endpoint: u8[>..] = [];
    endpoint.append(base);
    if base.len != 0 || router.prefix_bytes != 0 {
        add_status_route(router, endpoint, action, options.modules, StatusView.Dashboard);
    }
    endpoint.append("/");
    add_status_route(router, endpoint, action, options.modules, StatusView.Dashboard);
    endpoint.append("json");
    add_status_route(router, endpoint, action, options.modules, StatusView.Json);
    if router.issue.error == RouteError.None {
        router.status_modules |= options.modules;
        router.status_duration_stats = router.status_duration_stats || options.duration_stats;
    }
}

fn add_status_route<R>(router: Router<R>&, path: u8[:], action: R, modules: i64, view: StatusView) {
    get(router, path, action);
    if router.issue.error != RouteError.None {
        return;
    }
    let entry .= router.entries[router.entries.len - 1];
    if entry.captures != 0 {
        route_fail(router, RouteError.InvalidPath);
        return;
    }
    entry.status_view = view;
    entry.status_modules = modules;
    entry.policy.head_from_get = true;
    entry.policy.method_not_allowed = true;
}

fn prometheus<R>(router: Router<R>&, path: u8[:], action: R, options: PrometheusOptions = PrometheusOptions {
    }) {
    if !route_registration_ready(router, "GET", path, RouteOptions {
        }) {
        return;
    }
    if !route_path_syntax(path) {
        route_fail(router, RouteError.InvalidPath);
        return;
    }
    if !valid_prometheus_options(options) || router.current_execution != ExecutionClass.Inline {
        route_fail(router, RouteError.UnsupportedOptions);
        return;
    }
    add_status_route(router, path, action, options.modules, StatusView.Prometheus);
    if router.issue.error == RouteError.None {
        router.status_modules |= options.modules | STATUS_PROMETHEUS;
        router.status_duration_stats = router.status_duration_stats || options.duration_stats;
        router.prom_max_hosts = options.max_hosts;
        router.prom_max_routes = options.max_routes;
    }
}
