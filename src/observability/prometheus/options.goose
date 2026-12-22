namespace silly;

import src.observability.status.options;

const STATUS_PROMETHEUS: i64 = 64;
const STATUS_MASK_ALL: i64 = STATUS_ALL | STATUS_PROMETHEUS;
const PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";
const PROMETHEUS_BYTES_MAX = 131072;
const PROMETHEUS_DEFAULT_MAX_HOSTS = 32;
const PROMETHEUS_HARD_MAX_HOSTS = 64;
const PROMETHEUS_DEFAULT_MAX_ROUTES = 64;
const PROMETHEUS_HARD_MAX_ROUTES = 128;
const PROMETHEUS_SERIES_MAX = 256;

struct PrometheusOptions {
    modules: i64 = STATUS_ALL,
    duration_stats: bool = false,
    max_hosts: i64 = PROMETHEUS_DEFAULT_MAX_HOSTS,
    max_routes: i64 = PROMETHEUS_DEFAULT_MAX_ROUTES,
}

fn valid_prometheus_options(options: PrometheusOptions) -> bool {
    if options.modules <= 0 || (options.modules & STATUS_ALL) != options.modules {
        return false;
    }
    if options.max_hosts < 1 || options.max_hosts > PROMETHEUS_HARD_MAX_HOSTS {
        return false;
    }
    if options.max_routes < 1 || options.max_routes > PROMETHEUS_HARD_MAX_ROUTES {
        return false;
    }
    return true;
}
