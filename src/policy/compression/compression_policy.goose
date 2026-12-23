namespace silly;

import .compression_types;
import src.policy.response_policy;
import src.policy.response_policy_types;
import src.routing.server.route_driver;
import src.routing.server.route_lifecycle;
import src.routing.types.route_plan;
import src.routing.types.route_types;
import src.server.io.server_body;
import src.streaming.core.stream_driver;

fn compress<R>(router: Router<R>&, policy: CompressionOptions) {
    if !response_policy_ready(router) {
        return;
    }
    if !valid_compression_options(policy) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var entry = inherited_response_policy(router);
    entry.compress_declared = true;
    entry.compression.enabled = policy.enabled;
    entry.compression.gzip = policy.gzip;
    entry.compression.gzip_quality = policy.gzip_quality;
    entry.compression.brotli = policy.brotli;
    entry.compression.brotli_quality = policy.brotli_quality;
    entry.compression.zstd = policy.zstd;
    entry.compression.zstd_quality = policy.zstd_quality;
    if !entry.min_size_declared {
        entry.compression.min_size = policy.min_size;
    }
    router.current_response_policy = router.response_policies.len;
    router.response_policies.push(entry);
}

fn compress_minimum_size<R>(router: Router<R>&, min_size: i64) {
    if !response_policy_ready(router) {
        return;
    }
    if min_size < 0 {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var entry = inherited_response_policy(router);
    entry.min_size_declared = true;
    entry.compression.min_size = min_size;
    router.current_response_policy = router.response_policies.len;
    router.response_policies.push(entry);
}

fn apply_compression_codecs(opts: CompressionOptions&, src: CompressionOptions) {
    opts.enabled = src.enabled;
    opts.gzip = src.gzip;
    opts.gzip_quality = src.gzip_quality;
    opts.brotli = src.brotli;
    opts.brotli_quality = src.brotli_quality;
    opts.zstd = src.zstd;
    opts.zstd_quality = src.zstd_quality;
}

fn selected_compression_policy<R>(plan: RoutePlan<R>, scope: i64, path: const u8[:]) -> CompressionOptions {
    if (plan.status_modules & ROUTE_COMPRESSION_ENABLED_BIT) == 0 {
        return CompressionOptions {
        };
    }
    var opts = CompressionOptions {
    };
    for entry in plan.response_policies {
        if entry.scope == 0 && entry.prefix_bytes == 0 {
            if entry.compress_declared {
                apply_compression_codecs(opts, entry.compression);
            }
            if entry.min_size_declared {
                opts.min_size = entry.compression.min_size;
            }
        }
    }
    var compress_len: i64 = -1;
    var min_size_len: i64 = -1;
    for entry in plan.response_policies {
        if entry.scope != scope {
            continue;
        }
        let prefix = plan.bytes[entry.prefix_start..entry.prefix_start + entry.prefix_bytes];
        if entry.prefix_bytes != 0 && !response_policy_prefix(prefix, path) {
            continue;
        }
        if entry.compress_declared && entry.prefix_bytes >= compress_len {
            compress_len = entry.prefix_bytes;
            apply_compression_codecs(opts, entry.compression);
        }
        if entry.min_size_declared && entry.prefix_bytes >= min_size_len {
            min_size_len = entry.prefix_bytes;
            opts.min_size = entry.compression.min_size;
        }
    }
    return opts;
}

fn driver_compression_enabled<R>(plan: RoutePlan<R>) -> bool {
    return (plan.status_modules & ROUTE_COMPRESSION_ENABLED_BIT) != 0;
}

fn driver_compression_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_compression_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return driver_compression_enabled(driver.plan);
}

fn driver_compression_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return driver_compression_enabled(driver.plan);
}

fn driver_compression_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return driver_compression_enabled(driver.lifecycle.plan);
}

fn driver_compression_policy<R>(plan: RoutePlan<R>, scope: i64, target: const u8[:]) -> CompressionOptions {
    if (plan.status_modules & ROUTE_COMPRESSION_ENABLED_BIT) == 0 {
        return CompressionOptions {
        };
    }
    return selected_compression_policy(plan, scope, target);
}

fn driver_compression_policy(driver: NoState&, scope: i64, target: const u8[:]) -> CompressionOptions {
    return CompressionOptions {
    };
}

fn driver_compression_policy<R, A>(
    driver: RouteDriver<R, A> & ,
    scope: i64,
    target: const u8[:],
) -> CompressionOptions {
    return driver_compression_policy(driver.plan, scope, target);
}

fn driver_compression_policy<R, A>(
    driver: LifecycleDriver<R, A> & ,
    scope: i64,
    target: const u8[:],
) -> CompressionOptions {
    return driver_compression_policy(driver.plan, scope, target);
}

fn driver_compression_policy<R, A, S>(
    driver: StreamDriver<R, A, S> & ,
    scope: i64,
    target: const u8[:],
) -> CompressionOptions {
    return driver_compression_policy(driver.lifecycle.plan, scope, target);
}
