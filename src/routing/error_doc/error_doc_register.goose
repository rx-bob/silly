namespace silly;

import src.policy.header_rewrite.header_rewrite_types;
import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_register;
import src.routing.redirect.redirect_types;
import src.routing.router.access_log_declaration;
import src.routing.types.route_types;

fn error_doc_decl_count<R>(router: Router<R>&) -> i64 {
    var count: i64 = 0;
    for declaration in router.rewrite_declarations {
        if is_error_doc_op(declaration.command.operation) {
            count += 1;
        }
    }
    return count;
}

fn error_doc_ready<R>(router: Router<R>&) -> bool {
    if router.issue.error != RouteError.None {
        return false;
    }
    if router.prepared {
        route_fail(router, RouteError.AlreadyPrepared);
    } else if !valid_route_limits(router.limits) {
        route_fail(router, RouteError.InvalidLimits);
    } else if error_doc_decl_count(router) >= ERROR_DOC_DECLS_MAX {
        route_fail(router, RouteError.PolicyLimit);
    } else if router.current_access_path_scope < 0 || !literal_policy_prefix(router) {
        route_fail(router, RouteError.InvalidPolicy);
    }
    return router.issue.error == RouteError.None;
}

fn register_error_doc<R>(router: Router<R>&, status: i32, url: const u8[:]) {
    if router.bytes.len > router.limits.storage_bytes_max
        || url.len > router.limits.storage_bytes_max - router.bytes.len {
            route_fail(router, RouteError.StorageLimit);
            return;
    }
    access_log_scope_root(router);
    let value_start = router.bytes.len;
    router.bytes.append(url);
    router.rewrite_declarations.push(HeaderRewriteDeclaration {
        command: HeaderRewriteCommand {
            operation: HeaderRewrite.ErrorDoc,
            name_start: status as i64,
            name_bytes: 0,
            value_start: value_start,
            value_bytes: url.len,
        },
        phase: HeaderRewritePhase.Final,
        scope: router.current_access_path_scope,
    });
}

fn error_doc<R>(router: Router<R>&, status: i32, url: const u8[:]) {
    if !error_doc_ready(router) {
        return;
    }
    if !valid_error_doc_status(status) || !valid_error_doc_url(url) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    register_error_doc(router, status, url);
}

fn error_doc<R>(router: Router<R>&, options: ErrorDocOptions) {
    error_doc(router, options.status, options.url);
}

fn error_docs<R>(router: Router<R>&, statuses: const i32[:], url: const u8[:]) {
    if !error_doc_ready(router) {
        return;
    }
    if statuses.len == 0 || !valid_error_doc_url(url) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var seen: u64[4] = [0; 4];
    for status in statuses {
        if !valid_error_doc_status(status) {
            route_fail(router, RouteError.InvalidPolicy);
            return;
        }
        let offset = (status - ERROR_DOC_STATUS_MIN) as i64;
        let word = offset / 64;
        let bit = (1 as u64) << ((offset % 64) as u64);
        if (seen[word] & bit) != 0 {
            route_fail(router, RouteError.InvalidPolicy);
            return;
        }
        seen[word] |= bit;
    }
    for status in statuses {
        if !error_doc_ready(router) {
            return;
        }
        register_error_doc(router, status, url);
        if router.issue.error != RouteError.None {
            return;
        }
    }
}

fn scope_has_local_error_doc<R>(router: Router<R>&, leaf: i64) -> bool {
    for declaration in router.rewrite_declarations {
        if declaration.scope == leaf && is_error_doc_op(declaration.command.operation) {
            return true;
        }
    }
    return false;
}

fn error_doc_find_status(commands: HeaderRewriteCommand[:], status: i64) -> i64 {
    for index in commands.len {
        if commands[index].name_start == status {
            return index;
        }
    }
    return -1;
}

fn prepare_error_doc_leaf<R>(router: Router<R>&, leaf: i64,
    compiled_total: i64&) -> HeaderRewriteSpan {
        let parent = router.access_log_path_scopes[leaf].parent;
        assert(parent < leaf);
        if !scope_has_local_error_doc(router, leaf) {
            if parent < 0 {
                return HeaderRewriteSpan {
                };
            }
            return router.rewrite_selections[parent].error_doc;
        }
        var effective: HeaderRewriteCommand[..] = [..ERROR_DOC_PER_SCOPE_MAX];
        if parent >= 0 {
            let inherited = router.rewrite_selections[parent].error_doc;
            for offset in inherited.count {
                effective.push(router.rewrite_commands[inherited.start + offset]);
            }
        }
        var seen: u64[4] = [0; 4];
        for declaration in router.rewrite_declarations {
            if declaration.scope != leaf || !is_error_doc_op(declaration.command.operation) {
                continue;
            }
            let cmd = declaration.command;
            let status = cmd.name_start;
            if status < (ERROR_DOC_STATUS_MIN as i64) || status > (ERROR_DOC_STATUS_MAX as i64) {
                route_fail(router, RouteError.InvalidPolicy);
                return HeaderRewriteSpan {
                };
            }
            let offset = status - (ERROR_DOC_STATUS_MIN as i64);
            let word = offset / 64;
            let bit = (1 as u64) << ((offset % 64) as u64);
            if (seen[word] & bit) != 0 {
                route_fail(router, RouteError.InvalidPolicy);
                return HeaderRewriteSpan {
                };
            }
            seen[word] |= bit;
            let found = error_doc_find_status(effective[..], status);
            if found >= 0 {
                effective[found] = cmd;
            } else if effective.len >= ERROR_DOC_PER_SCOPE_MAX {
                route_fail(router, RouteError.PolicyLimit);
                return HeaderRewriteSpan {
                };
            } else {
                effective.push(cmd);
            }
        }
        if effective.len > ERROR_DOC_COMPILED_ENTRIES_MAX - compiled_total {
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

fn validate_error_doc_entries<R>(router: Router<R>&) -> bool {
    var has_error_docs = false;
    for declaration in router.rewrite_declarations {
        if !is_error_doc_op(declaration.command.operation) {
            continue;
        }
        has_error_docs = true;
        let cmd = declaration.command;
        let url = router.bytes[cmd.value_start..cmd.value_start + cmd.value_bytes];
        if !valid_error_doc_url(url) {
            route_fail(router, RouteError.InvalidPolicy);
            return true;
        }
        let parsed = parse_redirect_url(url);
        if parsed.absolute && !static_internal_host_matches(router, parsed, url) {
            route_fail(router, RouteError.InvalidPolicy);
            return true;
        }
    }
    return has_error_docs;
}
