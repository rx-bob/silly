namespace silly;

import .header_rewrite_types;
import src.handlers.state;
import src.http.core.http_headers;
import src.policy.request_env.request_env_policy;
import src.policy.request_env.request_env_types;
import src.policy.response_policy;
import src.request.headers.headers;
import src.routing.error_doc.error_doc_register;
import src.routing.error_doc.error_doc_types;
import src.routing.reproxy.reproxy_register;
import src.routing.reproxy.reproxy_types;
import src.routing.router.access_log_declaration;
import src.routing.server.route_driver;
import src.routing.types.access_log_plan;
import src.routing.types.route_types;
import src.runtime.lifecycle.lifecycle_driver;
import src.streaming.core.stream_driver;

fn header_rewrite_protected_for(name: u8[:],
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) -> bool {
        if policy == HeaderRewritePolicy.UpstreamRequest {
            for protected in["Host", "Authorization", "Connection", "Keep-Alive",
                "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer",
                "Transfer-Encoding", "Upgrade", "Proxy-Connection", "Content-Length",
                "Expect", "HTTP2-Settings"] {
                    if header_name_equal(name, protected) {
                        return true;
                    }
                }
            return false;
        }
        for protected in["Content-Length", "Transfer-Encoding", "Connection", "Trailer",
            "Upgrade", "TE", "Keep-Alive", "Proxy-Connection", "HTTP2-Settings", "Server", "Date"] {
                if header_name_equal(name, protected) {
                    return true;
                }
            }
        return false;
    }

fn header_rewrite_protected(name: u8[:]) -> bool {
    return header_rewrite_protected_for(name, HeaderRewritePolicy.Response);
}

fn header_rewrite_non_env_count<R>(router: Router<R>&) -> i64 {
    var count: i64 = 0;
    for declaration in router.rewrite_declarations {
        if !is_env_rewrite_op(declaration.command.operation)
            && !is_error_doc_op(declaration.command.operation)
            && !is_reproxy_op(declaration.command.operation)
            && !is_acl_op(declaration.command.operation) {
                count += 1;
        }
    }
    return count;
}

fn header_rewrite_ready<R>(router: Router<R>&, phase: HeaderRewritePhase) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if header_rewrite_non_env_count(router) >= router.limits.header_rewrites_max {
        route_fail(router, RouteError.PolicyLimit);
    } else if router.current_access_path_scope < 0 || !literal_policy_prefix(router)
        || (phase != HeaderRewritePhase.Final && phase != HeaderRewritePhase.Early
        && phase != HeaderRewritePhase.All) {
            route_fail(router, RouteError.InvalidPolicy);
    }
    return router.issue.error == RouteError.None;
}

fn header_rewrite_name_valid(name: u8[:],
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) -> bool {
        return valid_header_name(name) && !header_rewrite_protected_for(name, policy);
    }

fn header_rewrite_token_list_valid(names: u8[:], policy: HeaderRewritePolicy,
    allow_protected: bool) -> bool {
        if names.len == 0 {
            return true;
        }
        var start: i64 = 0;
        for end in names.len + 1 {
            if end < names.len && names[end] != ',' {
                continue;
            }
            let token = names[start..end];
            let valid = if allow_protected {
                valid_header_name(token)
            } else {
                header_rewrite_name_valid(token, policy)
            };
            if !valid {
                return false;
            }
            start = end + 1;
        }
        return true;
    }

fn register_header_rewrite<R>(router: Router<R>&, operation: HeaderRewrite,
    name: u8[:], value: u8[:], phase: HeaderRewritePhase) {
        if router.bytes.len > router.limits.storage_bytes_max
            || name.len > router.limits.storage_bytes_max - router.bytes.len
            || value.len > router.limits.storage_bytes_max - router.bytes.len - name.len {
                route_fail(router, RouteError.StorageLimit);
                return;
        }
        access_log_scope_root(router);
        let name_start = router.bytes.len;
        for byte in name {
            router.bytes.push(header_lower(byte));
        }
        let value_start = router.bytes.len;
        router.bytes.append(value);
        router.rewrite_declarations.push(HeaderRewriteDeclaration {
            command: HeaderRewriteCommand {
                operation: operation,
                name_start: name_start,
                name_bytes: name.len,
                value_start: value_start,
                value_bytes: value.len,
            },
            phase: phase,
            scope: router.current_access_path_scope,
        });
    }

fn rewrite_header<R>(router: Router<R>&, operation: HeaderRewrite, name: u8[:],
    value: u8[:], phase: HeaderRewritePhase = HeaderRewritePhase.Final,
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) {
        if !header_rewrite_ready(router, phase) {
            return;
        }
        if (operation != HeaderRewrite.Add && operation != HeaderRewrite.Append
            && operation != HeaderRewrite.Merge && operation != HeaderRewrite.Set
            && operation != HeaderRewrite.SetIfEmpty)
            || !header_rewrite_name_valid(name, policy) || !valid_header_value(value) {
                route_fail(router, RouteError.InvalidPolicy);
                return;
        }
        let trimmed = trim_http_space(value);
        let available = router.limits.header_rewrite_line_bytes_max - 4;
        if name.len > available || trimmed.len > available - name.len {
            route_fail(router, RouteError.StorageLimit);
            return;
        }
        register_header_rewrite(router, operation, name, trimmed, phase);
    }

fn remove_header<R>(router: Router<R>&, name: u8[:],
    phase: HeaderRewritePhase = HeaderRewritePhase.Final,
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) {
        if !header_rewrite_ready(router, phase) {
            return;
        }
        if !header_rewrite_name_valid(name, policy) {
            route_fail(router, RouteError.InvalidPolicy);
            return;
        }
        if name.len > router.limits.header_rewrite_line_bytes_max - 4 {
            route_fail(router, RouteError.StorageLimit);
            return;
        }
        register_header_rewrite(router, HeaderRewrite.Unset, name, "", phase);
    }

fn retain_headers<R>(router: Router<R>&, names: const u8[:][:],
    phase: HeaderRewritePhase = HeaderRewritePhase.Final,
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) {
        if !header_rewrite_ready(router, phase) {
            return;
        }
        var joined: u8[>..] = [];
        for index in names.len {
            let name = names[index];
            if !header_rewrite_name_valid(name, policy) {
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
        register_header_rewrite(router, HeaderRewrite.UnsetUnless, joined, "", phase);
    }

fn header_rewrite_local_count<R>(router: Router<R>&, leaf: i64, phase: HeaderRewritePhase) -> i64 {
    var count: i64 = 0;
    for declaration in router.rewrite_declarations {
        if declaration.scope == leaf
            && declaration.command.operation != HeaderRewrite.Expires
            && !is_env_rewrite_op(declaration.command.operation)
            && !is_error_doc_op(declaration.command.operation)
            && !is_reproxy_op(declaration.command.operation)
            && !is_acl_op(declaration.command.operation)
            && (declaration.phase == phase || declaration.phase == HeaderRewritePhase.All) {
                count += 1;
        }
    }
    return count;
}

fn scope_has_local_expiry<R>(router: Router<R>&, leaf: i64) -> bool {
    for declaration in router.rewrite_declarations {
        if declaration.scope == leaf && declaration.command.operation == HeaderRewrite.Expires {
            return true;
        }
    }
    return false;
}

fn resolve_lineage_expiry<R>(router: Router<R>&, lineage: const i64[:]) -> i64 {
    var winning: i64 = -1;
    for step in lineage.len {
        let scope = lineage[lineage.len - step - 1];
        for decl_idx in router.rewrite_declarations.len {
            let declaration = router.rewrite_declarations[decl_idx];
            if declaration.scope == scope && declaration.command.operation == HeaderRewrite.Expires {
                if declaration.command.value_bytes == 0 {
                    winning = -1;
                } else {
                    winning = decl_idx;
                }
            }
        }
    }
    return winning;
}

fn preflight_header_rewrite_phase<R>(router: Router<R>&, counts: HeaderRewriteSelection[:],
    leaf: i64, phase: HeaderRewritePhase, remaining: i64&) -> HeaderRewriteSpan {
        let parent = router.access_log_path_scopes[leaf].parent;
        assert(parent < leaf);
        var inherited: i64 = 0;
        if parent >= 0 {
            inherited = if phase == HeaderRewritePhase.Early {
                counts[parent].early.count
            } else {
                counts[parent].final.count
            };
        }
        let local = header_rewrite_local_count(router, leaf, phase);
        let local_expiry = phase == HeaderRewritePhase.Final && scope_has_local_expiry(router, leaf);
        if local == 0 && !local_expiry {
            return HeaderRewriteSpan {
                count: inherited,
                ..
            };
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
        var count: i64 = 0;
        if phase == HeaderRewritePhase.Final && resolve_lineage_expiry(router, lineage) >= 0 {
            count += 1;
        }
        for step in lineage.len {
            count += header_rewrite_local_count(router, lineage[step], phase);
        }
        if count > remaining {
            route_fail(router, RouteError.PolicyLimit);
            return HeaderRewriteSpan {
            };
        }
        remaining -= count;
        return HeaderRewriteSpan {
            count: count,
            ..
        };
    }

fn preflight_header_rewrites<R>(router: Router<R>&) -> bool {
    var remaining = router.limits.header_rewrite_commands_max;
    var counts: HeaderRewriteSelection[..] = [..router.access_log_path_scopes.len];
    for leaf in router.access_log_path_scopes.len {
        let final = preflight_header_rewrite_phase(router, counts, leaf, HeaderRewritePhase.Final, remaining);
        let early = preflight_header_rewrite_phase(router, counts, leaf, HeaderRewritePhase.Early, remaining);
        if router.issue.error != RouteError.None {
            return false;
        }
        counts.push(HeaderRewriteSelection {
            final: final,
            early: early,
        });
    }
    return true;
}

fn prepare_header_rewrite_phase<R>(router: Router<R>&, leaf: i64,
    phase: HeaderRewritePhase) -> HeaderRewriteSpan {
        let parent = router.access_log_path_scopes[leaf].parent;
        let has_local = header_rewrite_local_count(router, leaf, phase) != 0
            || (phase == HeaderRewritePhase.Final && scope_has_local_expiry(router, leaf));
        if !has_local {
            if parent < 0 {
                return HeaderRewriteSpan {
                };
            }
            let inherited = router.rewrite_selections[parent];
            return if phase == HeaderRewritePhase.Early {
                inherited.early
            } else {
                inherited.final
            };
        }
        var lineage: i64[..] = [..router.access_log_path_scopes.len];
        var current = leaf;
        for step in router.access_log_path_scopes.len {
            if current < 0 {
                break;
            }
            assert(current < router.access_log_path_scopes.len);
            lineage.push(current);
            let parent_scope = router.access_log_path_scopes[current].parent;
            assert(parent_scope < current);
            current = parent_scope;
        }
        assert(current < 0);
        let start = router.rewrite_commands.len;
        if phase == HeaderRewritePhase.Final {
            let expiry_idx = resolve_lineage_expiry(router, lineage);
            if expiry_idx >= 0 {
                assert(router.rewrite_commands.len < router.limits.header_rewrite_commands_max);
                router.rewrite_commands.push(router.rewrite_declarations[expiry_idx].command);
            }
        }
        for step in lineage.len {
            let index = lineage.len - step - 1;
            for declaration in router.rewrite_declarations {
                if declaration.scope == lineage[index]
                    && declaration.command.operation != HeaderRewrite.Expires
                    && !is_env_rewrite_op(declaration.command.operation)
                    && !is_error_doc_op(declaration.command.operation)
                    && !is_reproxy_op(declaration.command.operation)
                    && !is_acl_op(declaration.command.operation)
                    && (declaration.phase == phase || declaration.phase == HeaderRewritePhase.All) {
                        assert(router.rewrite_commands.len < router.limits.header_rewrite_commands_max);
                        router.rewrite_commands.push(declaration.command);
                }
            }
        }
        return HeaderRewriteSpan {
            start: start,
            count: router.rewrite_commands.len - start
        };
    }

fn prepare_header_rewrites<R>(router: Router<R>&) {
    if router.rewrite_declarations.len == 0 || router.issue.error != RouteError.None
        || router.rewrite_selections.len != 0 {
            return;
    }
    if router.access_scope_overflow {
        route_fail(router, RouteError.PolicyLimit);
        return;
    }
    if !preflight_header_rewrites(router) {
        return;
    }
    for leaf in router.access_log_path_scopes.len {
        let final = prepare_header_rewrite_phase(router, leaf, HeaderRewritePhase.Final);
        let early = prepare_header_rewrite_phase(router, leaf, HeaderRewritePhase.Early);
        router.rewrite_selections.push(HeaderRewriteSelection {
            final: final,
            early: early,
        });
    }
    var env_compiled_total: i64 = 0;
    for leaf in router.access_log_path_scopes.len {
        let env = prepare_request_env_leaf(router, leaf, env_compiled_total);
        if router.issue.error != RouteError.None {
            return;
        }
        router.rewrite_selections[leaf].env = env;
    }
    var error_doc_compiled_total: i64 = 0;
    for leaf in router.access_log_path_scopes.len {
        let ed = prepare_error_doc_leaf(router, leaf, error_doc_compiled_total);
        if router.issue.error != RouteError.None {
            return;
        }
        router.rewrite_selections[leaf].error_doc = ed;
    }
    for leaf in router.access_log_path_scopes.len {
        router.rewrite_selections[leaf].reproxy = prepare_reproxy_leaf(router, leaf);
    }
    var acl_compiled_total: i64 = 0;
    for leaf in router.access_log_path_scopes.len {
        router.rewrite_selections[leaf].acl = prepare_acl_leaf(router, leaf, acl_compiled_total);
        if router.issue.error != RouteError.None {
            return;
        }
        router.rewrite_selections[leaf].acl_trusted = prepare_acl_trusted_leaf(router, leaf);
        if router.issue.error != RouteError.None {
            return;
        }
    }
}

fn header_rewrite_leaf<R>(plan: RoutePlan<R>, scope: i64, route_id: i64, path: u8[:]) -> i64 {
    if plan.rewrite_selections.len == 0 && plan.upstream_rewrite_selections.len == 0 {
        return -1;
    }
    if route_id >= 0 && route_id < plan.rewrite_route_scopes.len {
        return plan.rewrite_route_scopes[route_id];
    }
    var selected: i64 = 0;
    var longest: i64 = -1;
    for id in plan.rewrite_path_scopes.len {
        let candidate = plan.rewrite_path_scopes[id];
        if candidate.host_scope != scope {
            continue;
        }
        let prefix = plan.bytes[candidate.prefix_start..candidate.prefix_start + candidate.prefix_bytes];
        if candidate.prefix_bytes > longest && access_log_prefix_matches(prefix, path) {
            selected = id;
            longest = candidate.prefix_bytes;
        }
    }
    return selected;
}

fn header_rewrite_program<R>(plan: RoutePlan<R>, leaf: i64, phase: HeaderRewritePhase) -> HeaderRewriteProgram {
    return header_rewrite_program(header_rewrite_view(plan), leaf, phase);
}

fn header_rewrite_program(plan: HeaderRewritePlanView, leaf: i64, phase: HeaderRewritePhase) -> HeaderRewriteProgram {
    if leaf < 0 || leaf >= plan.selections.len {
        return HeaderRewriteProgram {
        };
    }
    let selection = plan.selections[leaf];
    let span = if phase == HeaderRewritePhase.Early {
        selection.early
    } else {
        selection.final
    };
    if span.count == 0 {
        return HeaderRewriteProgram {
        };
    }
    return HeaderRewriteProgram {
        commands: plan.commands[span.start..span.start + span.count],
        bytes: plan.bytes,
    };
}

fn header_rewrite_view<R>(plan: RoutePlan<R>) -> HeaderRewritePlanView {
    return HeaderRewritePlanView {
        commands: plan.rewrite_commands,
        selections: plan.rewrite_selections,
        bytes: plan.bytes,
    };
}

fn header_rewrite_view(driver: NoState&) -> HeaderRewritePlanView {
    return HeaderRewritePlanView {
    };
}

fn header_rewrite_view<R, A>(driver: RouteDriver<R, A> & ) -> HeaderRewritePlanView {
    return header_rewrite_view(driver.plan);
}

fn header_rewrite_view<R, A>(driver: LifecycleDriver<R, A> & ) -> HeaderRewritePlanView {
    return header_rewrite_view(driver.plan);
}

fn header_rewrite_view<R, A, S>(driver: StreamDriver<R, A, S> & ) -> HeaderRewritePlanView {
    return header_rewrite_view(driver.lifecycle.plan);
}
