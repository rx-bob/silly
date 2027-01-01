namespace standalone;

import silly from "../..";

import std;

import access_log.prepare;
import config;
import configuration.acl.apply;
import configuration.basic_auth.apply;
import configuration.dos_detector.apply;
import configuration.throttle_response.apply;
import configuration.types;
import site;

fn apply_header_rewrites(router: silly::Router<Route>&, config: Config&, start: i64, count: i64) -> ConfigMark {
    var failing = ConfigMark {
    };
    for offset in count {
        let rule = config.header_rewrites[start + offset];
        if rule.operation == silly::HeaderRewrite.UnsetUnless {
            var names: const u8[:][..] = [..rule.names_count];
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

fn apply_compression_policy(scope: silly::Router<Route>&, mark: ConfigMark,
    compression: silly::CompressionOptions, compression_declared: bool,
    min_size_declared: bool) -> ConfigMark {
        if compression_declared {
            scope.compress(compression);
            if scope.issue.error != silly::RouteError.None {
                return mark;
            }
        }
        if min_size_declared {
            scope.compress_minimum_size(compression.min_size);
            if scope.issue.error != silly::RouteError.None {
                return mark;
            }
        }
        return ConfigMark {
        };
    }

fn apply_expiry_policy(
    scope: silly::Router<Route>&,
    mark: ConfigMark,
    expiry: silly::ExpiryPolicy,
    declared: bool,
) -> ConfigMark {
    if declared {
        scope.expires(expiry);
        if scope.issue.error != silly::RouteError.None {
            return mark;
        }
    }
    return ConfigMark {
    };
}

fn apply_error_doc_rules(scope: silly::Router<Route>&, config: Config&, start: i64,
    count: i64) -> ConfigMark {
        for index in count {
            let rule = config.error_docs[start + index];
            let url = config.error_doc_bytes[rule.url_start..rule.url_start + rule.url_bytes];
            scope.error_doc(rule.status, url);
            if scope.issue.error != silly::RouteError.None {
                return rule.mark;
            }
        }
        return ConfigMark {
        };
    }

fn apply_request_env_rules(scope: silly::Router<Route>&, config: Config&, start: i64,
    count: i64) -> ConfigMark {
        for index in count {
            let rule = config.env_rules[start + index];
            let name = config.env_bytes[rule.name_start..rule.name_start + rule.name_bytes];
            if rule.unset {
                scope.unsetenv(name);
            } else {
                let value = config.env_bytes[rule.value_start..rule.value_start + rule.value_bytes];
                scope.setenv(name, value);
            }
            if scope.issue.error != silly::RouteError.None {
                return rule.mark;
            }
        }
        return ConfigMark {
        };
    }

fn apply_reproxy_policy(
    scope: silly::Router<Route>&,
    mark: ConfigMark,
    enabled: bool,
    declared: bool,
) -> ConfigMark {
    if declared {
        scope.reproxy(enabled);
        if scope.issue.error != silly::RouteError.None {
            return mark;
        }
    }
    return ConfigMark {
    };
}

fn path_has_scope_policies(path: PathConfig) -> bool {
    return path.header_count > 0 || path.access_log_count > 0 || path.compression_declared
        || path.min_size_declared || path.expiry_declared || path.env_count > 0
        || path.error_doc_count > 0 || path.reproxy_declared
        || path.acl_count > 0 || path.acl_trusted_declared || path.basic_auth_id >= 0
        || path.dos_detector_id >= 0 || path.throttle_response_id >= 0;
}

fn apply_path_scope_policies(
    path_scope: silly::Router<Route>&,
    config: Config&,
    path: PathConfig,
    failing: ConfigMark&,
) {
    failing = apply_header_rewrites(path_scope, config, path.header_start, path.header_count);
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_access_logs(path_scope, config, path.access_log_start, path.access_log_count);
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_compression_policy(
            path_scope,
            path.mark,
            path.compression,
            path.compression_declared,
            path.min_size_declared,
        );
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_expiry_policy(path_scope, path.expiry_mark, path.expiry, path.expiry_declared);
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_request_env_rules(path_scope, config, path.env_start, path.env_count);
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_error_doc_rules(path_scope, config, path.error_doc_start, path.error_doc_count);
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_reproxy_policy(path_scope, path.reproxy_mark, path.reproxy_enabled, path.reproxy_declared);
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_acl_trusted_proxies(path_scope, config, path.acl_trusted_start,
            path.acl_trusted_count, path.acl_trusted_declared, path.acl_trusted_mark);
    }
    if path_scope.issue.error == silly::RouteError.None {
        failing = apply_acl_rules(path_scope, config, path.acl_start, path.acl_count);
    }
    if path_scope.issue.error == silly::RouteError.None && path.basic_auth_id >= 0 {
        failing = apply_basic_auth_rule(path_scope, config, path.basic_auth_id);
    }
    if path_scope.issue.error == silly::RouteError.None && path.dos_detector_id >= 0 {
        failing = apply_dos_detector_rule(path_scope, config, path.dos_detector_id);
    }
    if path_scope.issue.error == silly::RouteError.None && path.throttle_response_id >= 0 {
        failing = apply_throttle_response_rule(path_scope, config, path.throttle_response_id);
    }
}

fn configure_status_route(
    scope: silly::Router<Route>&,
    config: Config&,
    path: PathConfig,
    act: ActionConfig,
    failing: ConfigMark&,
) -> bool {
    let opts = silly::StatusOptions {
        modules: act.status_modules,
        duration_stats: act.status_duration_stats || config.duration_stats,
    };
    if path_has_scope_policies(path) {
        scope.scope(path.prefix) {
            path_scope => {
                apply_path_scope_policies(path_scope, config, path, failing);
                if path_scope.issue.error == silly::RouteError.None {
                    path_scope.status("", path.action_start, opts);
                }
            }
        }
    } else {
        scope.status(path.prefix, path.action_start, opts);
    }
    if scope.issue.error != silly::RouteError.None {
        failing = path.mark;
        return false;
    }
    return true;
}

fn configure_prometheus_route(
    scope: silly::Router<Route>&,
    config: Config&,
    path: PathConfig,
    act: ActionConfig,
    failing: ConfigMark&,
) -> bool {
    let opts = silly::PrometheusOptions {
        modules: act.status_modules,
        duration_stats: act.status_duration_stats || config.duration_stats,
        max_hosts: act.prom_max_hosts,
        max_routes: act.prom_max_routes,
    };
    if path_has_scope_policies(path) {
        scope.scope(path.prefix) {
            path_scope => {
                apply_path_scope_policies(path_scope, config, path, failing);
                if path_scope.issue.error == silly::RouteError.None {
                    path_scope.prometheus("", path.action_start, opts);
                }
            }
        }
    } else {
        scope.prometheus(path.prefix, path.action_start, opts);
    }
    if scope.issue.error != silly::RouteError.None {
        failing = path.mark;
        return false;
    }
    return true;
}

fn configure_redirect_route(
    scope: silly::Router<Route>&,
    config: Config&,
    path: PathConfig,
    act: ActionConfig,
    failing: ConfigMark&,
) -> bool {
    let url = config.redirect_urls[act.redirect_url_start..act.redirect_url_start + act.redirect_url_bytes];
    let opts = silly::RedirectOptions {
        status: act.redirect_status,
        internal: act.redirect_internal,
    };
    if path_has_scope_policies(path) {
        scope.scope(path.prefix) {
            path_scope => {
                apply_path_scope_policies(path_scope, config, path, failing);
                if path_scope.issue.error == silly::RouteError.None {
                    path_scope.redirect("", url, opts);
                }
            }
        }
    } else {
        scope.redirect(path.prefix, url, opts);
    }
    if scope.issue.error != silly::RouteError.None {
        failing = path.mark;
        return false;
    }
    return true;
}

fn configure_path_route(scope: silly::Router<Route>&, config: Config&, path: PathConfig,
    failing: ConfigMark&) -> bool {
        if path.action_count == 1 {
            let act = config.actions[path.action_start];
            if act.kind == ActionKind.Status {
                return configure_status_route(scope, config, path, act, failing);
            }
            if act.kind == ActionKind.Prometheus {
                return configure_prometheus_route(scope, config, path, act, failing);
            }
            if act.kind == ActionKind.Redirect {
                return configure_redirect_route(scope, config, path, act, failing);
            }
        }
        var actions: Route[..64] = [];
        var options = silly::RouteOptions {
        };
        for index in path.action_count {
            let act = config.actions[path.action_start + index];
            if act.pool >= 0 || act.kind == ActionKind.FastCgi
                || (act.ext_map_id >= 0 && config.ext_maps[act.ext_map_id].has_dynamic) {
                    options.body = silly::BodyMode.Streamed;
            }
            actions.push(path.action_start + index);
        }
        for offset in path.acl_count {
            let rule = config.acl_rules[path.acl_start + offset];
            if rule.action == silly::AclAction.Use && rule.use_action_id >= 0 {
                let act = config.actions[rule.use_action_id];
                if act.pool >= 0 || act.kind == ActionKind.FastCgi
                    || (act.ext_map_id >= 0 && config.ext_maps[act.ext_map_id].has_dynamic) {
                        options.body = silly::BodyMode.Streamed;
                }
            }
        }
        if path_has_scope_policies(path) {
            scope.scope(path.prefix) {
                path_scope => {
                    apply_path_scope_policies(path_scope, config, path, failing);
                    if path_scope.issue.error == silly::RouteError.None {
                        path_scope.prefix("", actions, options);
                    }
                }
            }
        } else {
            scope.prefix(path.prefix, actions, options);
        }
        if scope.issue.error != silly::RouteError.None {
            failing = path.mark;
            return false;
        }
        return true;
    }

fn configure_global_policies(router: silly::Router<Route>&, config: Config&) -> ConfigMark {
    var failing = apply_header_rewrites(router, config, config.global_header_start, config.global_header_count);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_access_logs(router, config, config.global_access_log_start, config.global_access_log_count);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_compression_policy(router, ConfigMark {
    }, config.compression, config.compression_declared, config.min_size_declared);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_expiry_policy(router, config.expiry_mark, config.expiry, config.expiry_declared);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_request_env_rules(router, config, config.global_env_start, config.global_env_count);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_error_doc_rules(router, config, config.global_error_doc_start, config.global_error_doc_count);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_reproxy_policy(router, config.reproxy_mark, config.reproxy_enabled, config.reproxy_declared);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_acl_trusted_proxies(router, config, config.global_acl_trusted_start,
        config.global_acl_trusted_count, config.global_acl_trusted_declared, config.global_acl_trusted_mark);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    failing = apply_acl_rules(router, config, config.global_acl_start, config.global_acl_count);
    if router.issue.error == silly::RouteError.None && config.global_basic_auth_id >= 0 {
        failing = apply_basic_auth_rule(router, config, config.global_basic_auth_id);
    }
    if router.issue.error == silly::RouteError.None && config.global_dos_detector_id >= 0 {
        failing = apply_dos_detector_rule(router, config, config.global_dos_detector_id);
    }
    if router.issue.error == silly::RouteError.None && config.global_throttle_response_id >= 0 {
        failing = apply_throttle_response_rule(router, config, config.global_throttle_response_id);
    }
    return failing;
}

fn configure_host_policies(scope: silly::Router<Route>&, config: Config&, host: HostConfig,
    failing: ConfigMark&) {
        failing = apply_header_rewrites(scope, config, host.header_start, host.header_count);
        if scope.issue.error == silly::RouteError.None {
            failing = apply_access_logs(scope, config, host.access_log_start, host.access_log_count);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_compression_policy(scope, host.mark, host.compression,
                host.compression_declared, host.min_size_declared);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_expiry_policy(scope, host.expiry_mark, host.expiry, host.expiry_declared);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_request_env_rules(scope, config, host.env_start, host.env_count);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_error_doc_rules(scope, config, host.error_doc_start, host.error_doc_count);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_reproxy_policy(scope, host.reproxy_mark, host.reproxy_enabled, host.reproxy_declared);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_acl_trusted_proxies(scope, config, host.acl_trusted_start,
                host.acl_trusted_count, host.acl_trusted_declared, host.acl_trusted_mark);
        }
        if scope.issue.error == silly::RouteError.None {
            failing = apply_acl_rules(scope, config, host.acl_start, host.acl_count);
        }
        if scope.issue.error == silly::RouteError.None && host.basic_auth_id >= 0 {
            failing = apply_basic_auth_rule(scope, config, host.basic_auth_id);
        }
        if scope.issue.error == silly::RouteError.None && host.dos_detector_id >= 0 {
            failing = apply_dos_detector_rule(scope, config, host.dos_detector_id);
        }
        if scope.issue.error == silly::RouteError.None && host.throttle_response_id >= 0 {
            failing = apply_throttle_response_rule(scope, config, host.throttle_response_id);
        }
    }

fn configure_routes(router: silly::Router<Route>&, config: Config&) -> ConfigMark {
    var failing = ConfigMark {
    };
    router.max_reprocesses(config.max_reprocesses);
    if router.issue.error != silly::RouteError.None {
        return config.max_reprocesses_mark;
    }
    router.max_delegations(config.max_delegations);
    if router.issue.error != silly::RouteError.None {
        return config.max_delegations_mark;
    }
    if config.proxy_actions > 0 {
        router.reproxy_remote_enabled(true);
    }
    if config.connect_actions > 0 {
        silly::allow_connect(router, true);
    }
    for action in config.actions {
        if action.pool >= 0 && action.tunnel {
            silly::allow_connect(router, true);
            break;
        }
    }
    failing = configure_global_policies(router, config);
    if router.issue.error != silly::RouteError.None {
        return failing;
    }
    for index in config.hosts.len {
        let host = config.hosts[index];
        let name = str("site", index);
        router.host(name) {
            scope =>
                configure_host_policies(scope, config, host, failing);
            if scope.issue.error == silly::RouteError.None {
                for path in config.paths[host.path_start..host.path_start + host.path_count] {
                    if !configure_path_route(scope, config, path, failing) {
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
