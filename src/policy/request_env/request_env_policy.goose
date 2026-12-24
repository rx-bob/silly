namespace silly;

import .request_env_types;
import src.policy.header_rewrite.header_rewrite_types;
import src.routing.router.access_log_declaration;
import src.routing.types.route_types;

fn request_env_decl_count<R>(router: Router<R>&) -> i64 {
    var count: i64 = 0;
    for declaration in router.rewrite_declarations {
        if is_env_rewrite_op(declaration.command.operation) {
            count += 1;
        }
    }
    return count;
}

fn request_env_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if request_env_decl_count(router) >= REQUEST_ENV_DECLS_MAX {
        route_fail(router, RouteError.PolicyLimit);
    } else if router.current_access_path_scope < 0 || !literal_policy_prefix(router) {
        route_fail(router, RouteError.InvalidPolicy);
    }
    return router.issue.error == RouteError.None;
}

fn register_request_env<R>(router: Router<R>&, operation: HeaderRewrite, name: const u8[:],
    value: const u8[:]) {
        if router.bytes.len > router.limits.storage_bytes_max
            || name.len > router.limits.storage_bytes_max - router.bytes.len
            || value.len > router.limits.storage_bytes_max - router.bytes.len - name.len {
                route_fail(router, RouteError.StorageLimit);
                return;
        }
        access_log_scope_root(router);
        let name_start = router.bytes.len;
        router.bytes.append(name);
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
            phase: HeaderRewritePhase.Final,
            scope: router.current_access_path_scope,
        });
    }

fn setenv<R>(router: Router<R>&, name: const u8[:], value: const u8[:]) {
    if !request_env_ready(router) {
        return;
    }
    if !valid_request_env_name(name) || !valid_request_env_value(value) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    register_request_env(router, HeaderRewrite.EnvSet, name, value);
}

fn unsetenv<R>(router: Router<R>&, name: const u8[:]) {
    if !request_env_ready(router) {
        return;
    }
    if !valid_request_env_name(name) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    register_request_env(router, HeaderRewrite.EnvUnset, name, "");
}

fn unsetenv_many<R>(router: Router<R>&, names: const u8[:][:]) {
    for name in names {
        unsetenv(router, name);
        if router.issue.error != RouteError.None {
            return;
        }
    }
}

fn scope_has_local_env<R>(router: Router<R>&, leaf: i64) -> bool {
    for declaration in router.rewrite_declarations {
        if declaration.scope == leaf && is_env_rewrite_op(declaration.command.operation) {
            return true;
        }
    }
    return false;
}

fn request_env_find_command(bytes: const u8[:], commands: HeaderRewriteCommand[:],
    name: const u8[:]) -> i64 {
        for index in commands.len {
            let cmd = commands[index];
            let entry_name = bytes[cmd.name_start..cmd.name_start + cmd.name_bytes];
            if request_env_bytes_equal(entry_name, name) {
                return index;
            }
        }
        return -1;
    }

fn prepare_request_env_leaf<R>(router: Router<R>&, leaf: i64,
    compiled_total: i64&) -> HeaderRewriteSpan {
        let parent = router.access_log_path_scopes[leaf].parent;
        assert(parent < leaf);
        if !scope_has_local_env(router, leaf) {
            if parent < 0 {
                return HeaderRewriteSpan {
                };
            }
            return router.rewrite_selections[parent].env;
        }
        var effective: HeaderRewriteCommand[..] = [..REQUEST_ENV_PER_SCOPE_MAX];
        if parent >= 0 {
            let inherited = router.rewrite_selections[parent].env;
            for offset in inherited.count {
                effective.push(router.rewrite_commands[inherited.start + offset]);
            }
        }
        for declaration in router.rewrite_declarations {
            if declaration.scope != leaf || !is_env_rewrite_op(declaration.command.operation) {
                continue;
            }
            let cmd = declaration.command;
            let name = router.bytes[cmd.name_start..cmd.name_start + cmd.name_bytes];
            let found = request_env_find_command(router.bytes, effective[..], name);
            if cmd.operation == HeaderRewrite.EnvSet {
                if found >= 0 {
                    effective[found] = cmd;
                } else if effective.len >= REQUEST_ENV_PER_SCOPE_MAX {
                    route_fail(router, RouteError.PolicyLimit);
                    return HeaderRewriteSpan {
                    };
                } else {
                    effective.push(cmd);
                }
            } else if found >= 0 {
                for index in found..effective.len - 1 {
                    effective[index] = effective[index + 1];
                }
                effective.pop();
            }
        }
        if effective.len > REQUEST_ENV_COMPILED_ENTRIES_MAX - compiled_total {
            route_fail(router, RouteError.PolicyLimit);
            return HeaderRewriteSpan {
            };
        }
        let start = router.rewrite_commands.len;
        for cmd in effective[..] {
            router.rewrite_commands.push(cmd);
        }
        compiled_total += effective.len;
        return HeaderRewriteSpan {
            start: start,
            count: effective.len,
        };
    }
