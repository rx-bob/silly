namespace silly;

import .header_rewrite;
import .header_rewrite_types;
import src.http.core.http_headers;
import src.limits;
import src.request.headers.headers;
import src.response.response;
import src.routing.router.access_log_declaration;
import src.routing.types.access_log_plan;
import src.routing.types.route_types;

// Standalone builder for compiled upstream request header and cookie rules.
root struct UpstreamHeaderRules {
    commands: HeaderRewriteCommand[>..] = [],
    bytes: u8[>..] = [],
    error: ResponseError = ResponseError.None,
    limits: Limits = Limits {
    },
}

fn upstream_rules_fail(rules: UpstreamHeaderRules&, err: ResponseError) {
    if rules.error == ResponseError.None {
        rules.error = err;
    }
}

fn upstream_rules_push_command(rules: UpstreamHeaderRules&, op: HeaderRewrite,
    name: u8[:], value: u8[:], lowercase_name: bool) {
        if rules.error != ResponseError.None {
            return;
        }
        if rules.bytes.len > rules.limits.header_bytes_max
            || name.len > rules.limits.header_bytes_max - rules.bytes.len
            || value.len > rules.limits.header_bytes_max - rules.bytes.len - name.len {
                upstream_rules_fail(rules, ResponseError.HeaderBytesLimit);
                return;
        }
        let name_start = rules.bytes.len;
        if lowercase_name {
            for byte in name {
                rules.bytes.push(header_lower(byte));
            }
        } else {
            rules.bytes.append(name);
        }
        let value_start = rules.bytes.len;
        rules.bytes.append(value);
        rules.commands.push(HeaderRewriteCommand {
            operation: op,
            name_start: name_start,
            name_bytes: name.len,
            value_start: value_start,
            value_bytes: value.len,
        });
    }

fn upstream_rules_field(rules: UpstreamHeaderRules&, op: HeaderRewrite, name: u8[:], value: u8[:]) {
    if rules.error != ResponseError.None {
        return;
    }
    if !header_rewrite_name_valid(name, HeaderRewritePolicy.UpstreamRequest)
        || !valid_header_value(value) {
            upstream_rules_fail(rules, ResponseError.InvalidHeader);
            return;
    }
    let trimmed = trim_http_space(value);
    let available = rules.limits.header_line_bytes_max - 4;
    if name.len > available || trimmed.len > available - name.len {
        upstream_rules_fail(rules, ResponseError.HeaderBytesLimit);
        return;
    }
    upstream_rules_push_command(rules, op, name, trimmed, true);
}

fn upstream_rules_name_list(rules: UpstreamHeaderRules&, op: HeaderRewrite,
    names: const u8[:][:], allow_protected: bool, lowercase_names: bool) {
        if rules.error != ResponseError.None {
            return;
        }
        var joined: u8[>..] = [];
        for index in names.len {
            let name = names[index];
            let valid = if allow_protected {
                valid_header_name(name)
            } else {
                header_rewrite_name_valid(name, HeaderRewritePolicy.UpstreamRequest)
            };
            if !valid {
                upstream_rules_fail(rules, ResponseError.InvalidHeader);
                return;
            }
            let separator = if index > 0 {
                1
            } else {
                0
            };
            let available = rules.limits.header_bytes_max - rules.bytes.len - joined.len;
            if separator > available || name.len > available - separator {
                upstream_rules_fail(rules, ResponseError.HeaderBytesLimit);
                return;
            }
            if index > 0 {
                joined.push(',');
            }
            joined.append(name);
        }
        upstream_rules_push_command(rules, op, joined, "", lowercase_names);
    }

fn upstream_rules_program(rules: UpstreamHeaderRules&) -> HeaderRewriteProgram {
    if rules.error != ResponseError.None || rules.commands.len == 0 {
        return HeaderRewriteProgram {
        };
    }
    return HeaderRewriteProgram {
        commands: rules.commands,
        bytes: rules.bytes,
    };
}

fn add(rules: UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    upstream_rules_field(rules, HeaderRewrite.Add, name, value);
}

fn append(rules: UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    upstream_rules_field(rules, HeaderRewrite.Append, name, value);
}

fn merge(rules: UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    upstream_rules_field(rules, HeaderRewrite.Merge, name, value);
}

fn set(rules: UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    upstream_rules_field(rules, HeaderRewrite.Set, name, value);
}

fn set_if_empty(rules: UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    upstream_rules_field(rules, HeaderRewrite.SetIfEmpty, name, value);
}

fn unset(rules: UpstreamHeaderRules&, name: u8[:]) {
    let names: const u8[:][1] = [name];
    upstream_rules_name_list(rules, HeaderRewrite.Unset, names, false, true);
}

fn unset_unless(rules: UpstreamHeaderRules&, names: const u8[:][:]) {
    upstream_rules_name_list(rules, HeaderRewrite.UnsetUnless, names, false, true);
}

fn unset_cookies(rules: UpstreamHeaderRules&, names: const u8[:][:]) {
    upstream_rules_name_list(rules, HeaderRewrite.CookieUnset, names, true, false);
}

fn unset_cookies_unless(rules: UpstreamHeaderRules&, names: const u8[:][:]) {
    upstream_rules_name_list(rules, HeaderRewrite.CookieUnsetUnless, names, true, false);
}

fn program(rules: UpstreamHeaderRules&) -> HeaderRewriteProgram {
    return upstream_rules_program(rules);
}

fn register_upstream_header_rewrite<R>(router: Router<R>&, operation: HeaderRewrite,
    name: u8[:], value: u8[:], lowercase_name: bool) {
        if router.bytes.len > router.limits.storage_bytes_max
            || name.len > router.limits.storage_bytes_max - router.bytes.len
            || value.len > router.limits.storage_bytes_max - router.bytes.len - name.len {
                route_fail(router, RouteError.StorageLimit);
                return;
        }
        access_log_scope_root(router);
        let name_start = router.bytes.len;
        if lowercase_name {
            for byte in name {
                router.bytes.push(header_lower(byte));
            }
        } else {
            router.bytes.append(name);
        }
        let value_start = router.bytes.len;
        router.bytes.append(value);
        router.upstream_rewrite_declarations.push(HeaderRewriteDeclaration {
            command: HeaderRewriteCommand {
                operation: operation,
                name_start: name_start,
                name_bytes: name.len,
                value_start: value_start,
                value_bytes: value.len,
            },
            phase: HeaderRewritePhase.Final,
            scope: router.current_access_path_scope,
        });
    }

fn upstream_rewrite_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if router.upstream_rewrite_declarations.len >= router.limits.header_rewrites_max {
        route_fail(router, RouteError.PolicyLimit);
    } else if router.current_access_path_scope < 0 || !literal_policy_prefix(router) {
        route_fail(router, RouteError.InvalidPolicy);
    }
    return router.issue.error == RouteError.None;
}

fn proxy_rewrite_header<R>(router: Router<R>&, operation: HeaderRewrite, name: u8[:], value: u8[:]) {
    if !upstream_rewrite_ready(router) {
        return;
    }
    if (operation != HeaderRewrite.Add && operation != HeaderRewrite.Append
        && operation != HeaderRewrite.Merge && operation != HeaderRewrite.Set
        && operation != HeaderRewrite.SetIfEmpty)
        || !header_rewrite_name_valid(name, HeaderRewritePolicy.UpstreamRequest)
        || !valid_header_value(value) {
            route_fail(router, RouteError.InvalidPolicy);
            return;
    }
    let trimmed = trim_http_space(value);
    let available = router.limits.header_rewrite_line_bytes_max - 4;
    if name.len > available || trimmed.len > available - name.len {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    register_upstream_header_rewrite(router, operation, name, trimmed, true);
}

fn proxy_remove_header<R>(router: Router<R>&, name: u8[:]) {
    if !upstream_rewrite_ready(router) {
        return;
    }
    if !header_rewrite_name_valid(name, HeaderRewritePolicy.UpstreamRequest) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    if name.len > router.limits.header_rewrite_line_bytes_max - 4 {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    register_upstream_header_rewrite(router, HeaderRewrite.Unset, name, "", true);
}

fn proxy_retain_headers<R>(router: Router<R>&, names: const u8[:][:]) {
    proxy_name_list(router, HeaderRewrite.UnsetUnless, names, false, true);
}

fn proxy_remove_cookies<R>(router: Router<R>&, names: const u8[:][:]) {
    proxy_name_list(router, HeaderRewrite.CookieUnset, names, true, false);
}

fn proxy_retain_cookies<R>(router: Router<R>&, names: const u8[:][:]) {
    proxy_name_list(router, HeaderRewrite.CookieUnsetUnless, names, true, false);
}

fn proxy_name_list<R>(router: Router<R>&, operation: HeaderRewrite,
    names: const u8[:][:], allow_protected: bool, lowercase_names: bool) {
        if !upstream_rewrite_ready(router) {
            return;
        }
        var joined: u8[>..] = [];
        for index in names.len {
            let name = names[index];
            let valid = if allow_protected {
                valid_header_name(name)
            } else {
                header_rewrite_name_valid(name, HeaderRewritePolicy.UpstreamRequest)
            };
            if !valid {
                route_fail(router, RouteError.InvalidPolicy);
                return;
            }
            if name.len > router.limits.header_rewrite_line_bytes_max - 4 {
                route_fail(router, RouteError.StorageLimit);
                return;
            }
            let separator = if index > 0 {
                1
            } else {
                0
            };
            let available = router.limits.storage_bytes_max - router.bytes.len - joined.len;
            if separator > available || name.len > available - separator {
                route_fail(router, RouteError.StorageLimit);
                return;
            }
            if index > 0 {
                joined.push(',');
            }
            joined.append(name);
        }
        register_upstream_header_rewrite(router, operation, joined, "", lowercase_names);
    }

fn upstream_rewrite_local_count<R>(router: Router<R>&, leaf: i64) -> i64 {
    var count: i64 = 0;
    for declaration in router.upstream_rewrite_declarations {
        if declaration.scope == leaf {
            count += 1;
        }
    }
    return count;
}

fn preflight_upstream_header_rewrites<R>(router: Router<R>&) -> bool {
    var remaining = router.limits.header_rewrite_commands_max;
    var counts: HeaderRewriteSpan[..] = [..router.access_log_path_scopes.len];
    for leaf in router.access_log_path_scopes.len {
        let parent = router.access_log_path_scopes[leaf].parent;
        assert(parent < leaf);
        let inherited = if parent >= 0 {
            counts[parent].count
        } else {
            0
        };
        let local = upstream_rewrite_local_count(router, leaf);
        if local == 0 {
            counts.push(HeaderRewriteSpan {
                count: inherited,
                ..
            });
            continue;
        }
        if inherited > remaining || local > remaining - inherited {
            route_fail(router, RouteError.PolicyLimit);
            return false;
        }
        let count = inherited + local;
        remaining -= count;
        counts.push(HeaderRewriteSpan {
            count: count,
            ..
        });
    }
    return true;
}

fn prepare_upstream_rewrite_leaf<R>(router: Router<R>&, leaf: i64) -> HeaderRewriteSpan {
    let parent = router.access_log_path_scopes[leaf].parent;
    let has_local = upstream_rewrite_local_count(router, leaf) != 0;
    if !has_local {
        if parent < 0 {
            return HeaderRewriteSpan {
            };
        }
        return router.upstream_rewrite_selections[parent].final;
    }
    var lineage: i64[..] = [..router.access_log_path_scopes.len];
    var current = leaf;
    for step in router.access_log_path_scopes.len {
        if current < 0 {
            break;
        }
        lineage.push(current);
        current = router.access_log_path_scopes[current].parent;
    }
    let start = router.upstream_rewrite_commands.len;
    for step in lineage.len {
        let index = lineage.len - step - 1;
        for declaration in router.upstream_rewrite_declarations {
            if declaration.scope == lineage[index] {
                assert(router.upstream_rewrite_commands.len < router.limits.header_rewrite_commands_max);
                router.upstream_rewrite_commands.push(declaration.command);
            }
        }
    }
    return HeaderRewriteSpan {
        start: start,
        count: router.upstream_rewrite_commands.len - start,
    };
}

fn prepare_upstream_header_rewrites<R>(router: Router<R>&) {
    if router.upstream_rewrite_declarations.len == 0 || router.issue.error != RouteError.None
        || router.upstream_rewrite_selections.len != 0 {
            return;
    }
    if router.access_scope_overflow {
        route_fail(router, RouteError.PolicyLimit);
        return;
    }
    if !preflight_upstream_header_rewrites(router) {
        return;
    }
    for leaf in router.access_log_path_scopes.len {
        let final = prepare_upstream_rewrite_leaf(router, leaf);
        router.upstream_rewrite_selections.push(HeaderRewriteSelection {
            final: final,
            early: HeaderRewriteSpan {
            },
        });
    }
}

fn upstream_header_rewrite_program<R>(plan: RoutePlan<R>, leaf: i64) -> HeaderRewriteProgram {
    if leaf < 0 || leaf >= plan.upstream_rewrite_selections.len {
        return HeaderRewriteProgram {
        };
    }
    let span = plan.upstream_rewrite_selections[leaf].final;
    if span.count == 0 {
        return HeaderRewriteProgram {
        };
    }
    return HeaderRewriteProgram {
        commands: plan.upstream_rewrite_commands[span.start..span.start + span.count],
        bytes: plan.bytes,
    };
}
