namespace silly;

import src.http.core.http_host;
import src.routing.redirect.redirect_types;
import src.routing.router.prefix.registration;
import src.routing.router.router;
import src.routing.types.route_compile;
import src.routing.types.route_match;
import src.routing.types.route_prefix;
import src.routing.types.route_types;

fn max_reprocesses<R>(router: Router<R>&, limit: i64) {
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
        return;
    }
    if router.current_scope != 0 || router.prefix_bytes != 0 || !valid_max_reprocesses(limit) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    router.status_modules = encode_max_reprocesses(router.status_modules, limit);
}

fn redirect_ready<R>(router: Router<R>&, path: u8[:], url: u8[:], options: RedirectOptions) -> bool {
    if (path.len == 0 && router.prefix_bytes == 0)
        || (path.len > 0 && (path[0] != '/' || !route_prefix_literal(path))) {
            route_fail(router, RouteError.InvalidPath);
            return false;
    }
    if router.prefix_bytes > 0 {
        let mount = router.bytes[router.prefix_start..router.prefix_start + router.prefix_bytes];
        if !route_prefix_literal(mount) {
            route_fail(router, RouteError.InvalidPath);
            return false;
        }
    }
    if !valid_redirect_status(options.status) || !parse_redirect_url(url).valid {
        route_fail(router, RouteError.InvalidPolicy);
        return false;
    }
    if !route_registration_ready(router, "", path, RouteOptions {
    }) {
        return false;
    }
    if router.bytes.len > router.limits.storage_bytes_max
        || url.len > router.limits.storage_bytes_max - router.bytes.len {
            route_fail(router, RouteError.StorageLimit);
            return false;
    }
    return router.issue.error == RouteError.None;
}

fn redirect<R>(router: Router<R>&, path: u8[:], url: u8[:], options: RedirectOptions = RedirectOptions {
}) {
    if !redirect_ready(router, path, url, options) {
        return;
    }
    var scratch = PrefixPathScratch {
    };
    let path_error = prefix_canonical_path(router, path, scratch);
    if path_error != RouteError.None {
        route_fail(router, path_error);
        return;
    }
    let canonical = scratch.normalized;
    let conflicting = prefix_conflict(router, canonical);
    if conflicting >= 0 {
        route_fail(router, RouteError.DuplicatePrefix, conflicting);
        return;
    }
    let route_id = router.entries.len;
    let resolved = RouteOptions {
        execution: inherited_execution(router.current_execution, ExecutionClass.Inherit),
        ..
    };
    retain_route(router, "", canonical, default<R>(), resolved, EMPTY_PREFIX_SEGMENTS);
    if router.issue.error != RouteError.None {
        return;
    }
    if router.bytes.len > router.limits.storage_bytes_max
        || url.len > router.limits.storage_bytes_max - router.bytes.len {
            route_fail(router, RouteError.StorageLimit);
            return;
    }
    let url_start = router.bytes.len;
    router.bytes.append(url);
    router.prefix_index.push(route_id);
    router.entries[route_id].is_prefix = true;
    router.entries[route_id].redirect_url_start = url_start;
    router.entries[route_id].redirect_url_bytes = url.len;
    router.entries[route_id].redirect_flags = pack_redirect_flags(options.status, options.internal);
}

fn internal_redirect<R>(router: Router<R>&, path: u8[:], url: u8[:], status: i32 = 302) {
    redirect(router, path, url, RedirectOptions {
        status: status,
        internal: true,
    });
}

fn scope_has_wildcard_binding<R>(router: Router<R>&, scope: i64) -> bool {
    for binding in router.host_bindings {
        if binding.scope == scope && binding.kind == HostPatternKind.Wildcard {
            return true;
        }
    }
    return false;
}

fn static_internal_host_matches<R>(router: Router<R>&, parsed: ParsedRedirectUrl, url: const u8[:]) -> bool {
    if parsed.host_kind != RedirectHostKind.Exact {
        return true;
    }
    var norm_buf: u8[255] = [0; 255];
    let host_raw = url[parsed.host_start..parsed.host_start + parsed.host_bytes];
    let norm = parse_request_authority(host_raw, norm_buf);
    if !norm.valid {
        return false;
    }
    let eff_port = if parsed.port >= 0 {
        parsed.port
    } else if parsed.is_https {
        443
    } else {
        80
    };
    let norm_name = norm_buf[..norm.key_len];
    for binding in router.host_bindings {
        if binding.port >= 0 && binding.port != eff_port {
            continue;
        }
        let key = router.bytes[binding.key_start..binding.key_start + binding.key_bytes];
        if host_binding_matches(key, binding.kind, norm_name, norm.ip_literal) {
            return true;
        }
    }
    return false;
}

fn validate_redirect_entries<R>(router: Router<R>&) -> bool {
    var has_redirects = false;
    for index in router.entries.len {
        let entry = router.entries[index];
        if !entry_is_redirect(entry.redirect_flags) {
            continue;
        }
        has_redirects = true;
        let url = router.bytes[entry.redirect_url_start..entry.redirect_url_start + entry.redirect_url_bytes];
        let parsed = parse_redirect_url(url);
        if !parsed.valid {
            route_fail(router, RouteError.InvalidPolicy);
            return true;
        }
        if parsed.host_kind == RedirectHostKind.WildcardSubdomain
            && !scope_has_wildcard_binding(router, entry.scope) {
                route_fail(router, RouteError.InvalidPolicy);
                return true;
        }
        if entry_redirect_internal(entry.redirect_flags) && parsed.absolute
            && !static_internal_host_matches(router, parsed, url) {
                route_fail(router, RouteError.InvalidPolicy);
                return true;
        }
    }
    return has_redirects;
}
