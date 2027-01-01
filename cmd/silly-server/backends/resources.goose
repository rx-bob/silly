namespace standalone;

import client from "../../../packages/client";
import quic from "../../../packages/quic";
import silly from "../../..";

import os;

import client.backend_pool;
import client.http2_policy;
import client.http3_policy;
import client.transport;
import client.types;
import config;
import configuration.types;
import prepare;
import quic.client_dispatch;
import site;

fn backend_descriptor_count(backend: Config&) -> i64 {
    if backend.proxy_actions == 0 {
        return 0;
    }
    let options = silly_client::ClientOptions {
    };
    var count = 4 + 4 * options.concurrency_max;
    var needs_http3 = false;
    for action in backend.actions {
        if action.http3_ratio > 0 {
            needs_http3 = true;
        }
    }
    if needs_http3 {
        count += options.concurrency_max;
    }
    return count;
}

fn connect_descriptor_count(config: Config&, site_opts: silly::ServerOptions) -> i64 {
    if config.connect_actions == 0 {
        return 0;
    }
    return 2 + site_opts.connections_max * 2;
}

fn append_proxy_rewrite_range(prepared: PreparedSite&, config: Config&, start: i64, count: i64) {
    for offset in count {
        let rule = config.proxy_header_rewrites[start + offset];
        let name_start = prepared.proxy_header_bytes.len;
        if rule.names_count > 0 {
            let lowercase = rule.operation != silly::HeaderRewrite.CookieUnset
                && rule.operation != silly::HeaderRewrite.CookieUnsetUnless;
            for index in rule.names_count {
                if index > 0 {
                    prepared.proxy_header_bytes.push(',');
                }
                let op = config.header_names[rule.names_start + index];
                let name = config.header_bytes[op.start..op.start + op.bytes];
                if lowercase {
                    for b in name {
                        prepared.proxy_header_bytes.push(silly::header_lower(b));
                    }
                } else {
                    prepared.proxy_header_bytes.append(name);
                }
            }
        }
        let name_bytes = prepared.proxy_header_bytes.len - name_start;
        let value_start = prepared.proxy_header_bytes.len;
        if rule.value_bytes > 0 {
            let value_end = rule.value_start + rule.value_bytes;
            prepared.proxy_header_bytes.append(config.header_bytes[rule.value_start..value_end]);
        }
        prepared.proxy_header_commands.push(silly::HeaderRewriteCommand {
            operation: rule.operation,
            name_start: name_start,
            name_bytes: name_bytes,
            value_start: value_start,
            value_bytes: rule.value_bytes,
        });
    }
}

fn build_site_action(config: Config&, act: ActionConfig, mount: i64) -> SiteAction {
    let ca_span = if act.tls_ca_index >= 0 {
        config.upstream_tls_ca_spans[act.tls_ca_index]
    } else {
        TlsCaSpan {
        }
    };
    return SiteAction {
        mount: mount,
        pool: act.pool,
        fastcgi_endpoint: act.fastcgi_endpoint,
        fastcgi_doc_root_id: act.fastcgi_doc_root_id,
        fastcgi_send_delegated_uri: act.fastcgi_send_delegated_uri,
        fastcgi_send_delegated_uri_set: act.fastcgi_send_delegated_uri_set,
        mime_map_id: act.mime_map_id,
        proxy_fallback: false,
        connect: act.kind == ActionKind.Connect,
        connect_fallback: false,
        connect_rule_start: act.connect_rule_start,
        connect_rule_count: act.connect_rule_count,
        connect_attempt_delay_ms: act.connect_attempt_delay_ms,
        connect_name_resolution_delay_ms: act.connect_name_resolution_delay_ms,
        keepalive_timeout_ms: act.keepalive_timeout_ms,
        tunnel: act.tunnel,
        tunnel_io_timeout_ms: act.tunnel_io_timeout_ms,
        expect: act.expect,
        forward_close_connection: act.forward_close_connection,
        preserve_host: act.preserve_host,
        proxy_protocol: act.proxy_protocol,
        tls_verify: act.tls_verify,
        tls_ca_start: ca_span.start,
        tls_ca_len: ca_span.len,
        tls_cache_mode: act.tls_cache_mode,
        tls_cache_capacity: act.tls_cache_capacity,
        tls_cache_lifetime: act.tls_cache_lifetime,
        tls_cache_scope: act.tls_cache_scope,
        tls_cache_scope_id: act.tls_cache_scope_id,
        http2_ratio: act.http2_ratio,
        http2_force_cleartext: act.http2_force_cleartext,
        http2_max_concurrent_streams: act.http2_max_concurrent_streams,
        http3_ratio: act.http3_ratio,
        http3_ecn: act.http3_ecn,
        http3_max_concurrent_streams: act.http3_max_concurrent_streams,
        ..
    };
}

fn assign_acl_proxy_spans(config: Config&, acl_start: i64, acl_count: i64,
    span: silly::HeaderRewriteSpan, spans: silly::HeaderRewriteSpan[>..]&) {
        if span.count <= 0 {
            return;
        }
        for offset in acl_count {
            let use_id = config.acl_rules[acl_start + offset].use_action_id;
            if use_id >= 0 && use_id < config.actions.len && config.actions[use_id].pool >= 0 {
                spans[use_id] = span;
            }
        }
    }

fn prepare_proxy_path(prepared: PreparedSite&, config: Config&, path: PathConfig,
    host_rules: silly::HeaderRewriteSpan, spans: silly::HeaderRewriteSpan[>..]&) {
        let cmd_start = prepared.proxy_header_commands.len;
        append_proxy_rewrite_range(prepared, config, config.global_proxy_header_start,
            config.global_proxy_header_count);
        append_proxy_rewrite_range(prepared, config, host_rules.start, host_rules.count);
        append_proxy_rewrite_range(prepared, config, path.proxy_header_start, path.proxy_header_count);
        let cmd_count = prepared.proxy_header_commands.len - cmd_start;
        let start = path.action_start;
        let end = start + path.action_count;
        var last_proxy: i64 = -1;
        for index in start..end {
            if config.actions[index].pool >= 0 {
                last_proxy = index;
            }
        }
        let span = if cmd_count > 0 {
            silly::HeaderRewriteSpan {
                start: cmd_start,
                count: cmd_count,
            }
        } else {
            silly::HeaderRewriteSpan {
            }
        };
        for index in start..end {
            prepared.site_actions[index].proxy_fallback = index < last_proxy;
            if config.actions[index].kind == ActionKind.Connect {
                prepared.site_actions[index].connect_fallback = index < end - 1;
            }
            if config.actions[index].pool >= 0 && span.count > 0 {
                spans[index] = span;
            }
        }
        assign_acl_proxy_spans(config, path.acl_start, path.acl_count, span, spans);
    }

fn init_proxy_site_actions(prepared: PreparedSite&, config: Config&,
    spans: silly::HeaderRewriteSpan[>..]&) {
        var mount: i64 = 0;
        for index in config.actions.len {
            let act = config.actions[index];
            let has_mount = act.kind == ActionKind.FastCgi
                || (act.pool < 0 && act.kind != ActionKind.Status
                && act.kind != ActionKind.Prometheus && act.kind != ActionKind.Redirect
                && act.kind != ActionKind.Connect);
            var action_mount: i64 = -1;
            if has_mount {
                action_mount = mount;
                mount += 1;
            }
            prepared.site_actions.push(build_site_action(config, act, action_mount));
            spans.push(silly::HeaderRewriteSpan {
            });
        }
    }

fn assign_scope_acl_proxy_spans(prepared: PreparedSite&, config: Config&,
    host_rules: silly::HeaderRewriteSpan, acl_start: i64, acl_count: i64,
    spans: silly::HeaderRewriteSpan[>..]&) {
        if acl_count <= 0 {
            return;
        }
        let cmd_start = prepared.proxy_header_commands.len;
        append_proxy_rewrite_range(prepared, config, config.global_proxy_header_start,
            config.global_proxy_header_count);
        append_proxy_rewrite_range(prepared, config, host_rules.start, host_rules.count);
        let cmd_count = prepared.proxy_header_commands.len - cmd_start;
        assign_acl_proxy_spans(config, acl_start, acl_count, silly::HeaderRewriteSpan {
            start: cmd_start,
            count: cmd_count,
        }, spans);
    }

fn prepare_proxy_routes(prepared: PreparedSite&, config: Config&) {
    prepared.app.emit_via_header = config.emit_via_header;
    prepared.app.emit_x_forwarded_headers = config.emit_x_forwarded_headers;
    prepared.app.preserve_x_forwarded_proto = config.preserve_x_forwarded_proto;
    prepared.app.upstream_tls_ca_bytes.clear();
    prepared.app.upstream_tls_ca_bytes.append(config.upstream_tls_ca_bytes);
    var spans: silly::HeaderRewriteSpan[>..] = [];
    init_proxy_site_actions(prepared, config, spans);
    let empty_host_rules = silly::HeaderRewriteSpan {
    };
    assign_scope_acl_proxy_spans(prepared, config, empty_host_rules, config.global_acl_start,
        config.global_acl_count, spans);
    if config.hosts.len > 0 {
        for host in config.hosts {
            let host_rules = silly::HeaderRewriteSpan {
                start: host.proxy_header_start,
                count: host.proxy_header_count,
            };
            assign_scope_acl_proxy_spans(prepared, config, host_rules, host.acl_start, host.acl_count, spans);
            for path in config.paths[host.path_start..host.path_start + host.path_count] {
                prepare_proxy_path(prepared, config, path, host_rules, spans);
            }
        }
    } else {
        for path in config.paths {
            prepare_proxy_path(prepared, config, path, empty_host_rules, spans);
        }
    }
    for index in prepared.site_actions.len {
        let span = spans[index];
        if span.count > 0 {
            prepared.site_actions[index].header_rules = silly::HeaderRewriteProgram {
                commands: prepared.proxy_header_commands[span.start..span.start + span.count],
                bytes: prepared.proxy_header_bytes,
            };
        }
    }
}

fn finish_proxy_client(app: SiteApp&) -> bool {
    if app.client.epoch == 0 {
        return true;
    }
    if !silly_client::stop_client(app.client).ok {
        return false;
    }
    var finished = silly_client::finish_client(app.client);
    while !finished.complete && finished.error == silly_client::ClientError.None {
        sleep_ms(1);
        finished = silly_client::finish_client(app.client);
    }
    if finished.complete {
        app.pools.clear();
    }
    return finished.complete;
}

fn start_proxy_client(prepared: PreparedSite&) -> bool {
    prepared.app.actions = prepared.site_actions[..];
    prepared.app.connect_rules = prepared.connect_rules[..];
    if prepared.proxy_actions == 0 {
        return true;
    }
    var needs_http2 = false;
    var needs_http3 = false;
    for action in prepared.site_actions {
        if action.http2_ratio > 0 {
            needs_http2 = true;
        }
        if action.http3_ratio > 0 {
            needs_http3 = true;
        }
    }
    if needs_http2 && !silly_client::upstream_http2_supported() {
        return false;
    }
    if needs_http3 {
        if silly_client::register_quic_client_provider(silly_quic::client_dispatch()) < 0 {
            return false;
        }
    }
    var client_idle_timeout_ms: i64 = 0;
    for action in prepared.site_actions {
        if action.pool >= 0 && action.tunnel_io_timeout_ms > client_idle_timeout_ms {
            client_idle_timeout_ms = action.tunnel_io_timeout_ms;
        }
    }
    var client_options = silly_client::ClientOptions {
    };
    if client_idle_timeout_ms > 0 {
        client_options.idle_timeout_ms = client_idle_timeout_ms;
    }
    let started = silly_client::start_client(client_options);
    if !started.ok {
        return false;
    }
    prepared.app.client = started.client;
    prepared.app.actions = prepared.site_actions[..];
    for pool in prepared.backend_pools {
        var members: silly_client::Backend[..64] = [];
        for index in pool.first..pool.first + pool.count {
            let member = prepared.backend_members[index];
            members.push(silly_client::Backend {
                url: prepared.backend_bytes[member.start..member.start + member.length],
                weight: member.weight,
            });
        }
        let balancer = if pool.least {
            silly_client::BackendBalancer.LeastConn
        } else {
            silly_client::BackendBalancer.RoundRobin
        };
        let registered = silly_client::register_backend_pool(prepared.app.client, pool.name, members, balancer);
        if !registered.ok {
            finish_proxy_client(prepared.app);
            return false;
        }
        prepared.app.pools.push(registered.pool);
    }
    return true;
}
