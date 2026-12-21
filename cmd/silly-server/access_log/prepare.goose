namespace standalone;

import silly from "../../..";

import config;
import configuration.types;

fn apply_access_logs<R>(router: silly::Router<R>&, config: Config&, start: i64,
    count: i64) -> ConfigMark {
        for index in count {
            let rule = config.access_logs[start + index];
            let path = config.access_log_bytes[rule.path_start..rule.path_start + rule.path_bytes];
            if rule.has_format {
                let format =
                    config.access_log_bytes[rule.format_start..rule.format_start + rule.format_bytes];
                silly::access_log(router, silly::AccessLog {
                    path: path,
                    format: format,
                    escape: rule.escape,
                });
            } else {
                silly::access_log(router, silly::AccessLog {
                    path: path,
                    escape: rule.escape,
                });
            }
            if router.issue.error != silly::RouteError.None {
                return rule.mark;
            }
        }
        return ConfigMark {
        };
    }

fn open_shared_access_log_registry(access: const silly::AccessLogPlan&,
    sink_ids: i64[256]&) -> i64 {
        if access.declarations.len == 0 {
            return 0;
        }
        let registry = silly_transport::access_log_registry_create();
        if registry == 0 {
            return -1;
        }
        for i in access.declarations.len {
            let path = silly::access_log_path(access, i);
            let sink = silly_transport::access_log_sink_open(registry, path);
            if sink == 0 {
                silly_transport::access_log_registry_close(registry);
                return -1;
            }
            sink_ids[i] = sink;
        }
        return registry;
    }

fn close_shared_access_log_registry(registry: i64) {
    if registry != 0 {
        silly_transport::access_log_registry_close(registry);
    }
}
