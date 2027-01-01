namespace standalone;

import silly from "../../../..";

import activation;
import backends.handler;
import backends.transfer;
import config;
import configuration.custom_handler.runtime;
import configuration.fastcgi.spawn_manager;
import configuration.types;
import prepare;
import report;
import site;

struct SiteFileWrap {
}

fn wrap(w: SiteFileWrap, file: silly::StaticTransfer) -> SiteTransfer {
    return SiteTransfer {
        kind: SiteTransferKind.File,
        file: file,
    };
}

struct SiteFastCgiDispatcher {
}

fn find_site_mount_index(app: SiteApp&, mount: silly::FileMount&) -> i64 {
    for i in app.mounts.len {
        if app.mounts[i].root.fd == mount.root.fd
            && app.mounts[i].mime_map_id == mount.mime_map_id {
                return i;
        }
    }
    return -1;
}

fn append_fastcgi_script_path(dst: u8[..512]&, root: const u8[:], local: const u8[:]) -> bool {
    if root.len == 0 || root.len + 1 + local.len > 512 {
        return false;
    }
    dst.append(root);
    if root[root.len - 1] != '/' && (local.len == 0 || local[0] != '/') {
        dst.push('/');
    }
    dst.append(local);
    return true;
}

fn find_dynamic_mount_ext_map(app: SiteApp&, root_fd: i32, mount_idx: i64&) -> silly::CompiledExtensionMap {
    for i in app.mounts.len {
        if app.mounts[i].root.fd == root_fd && i < app.mount_ext_map_ids.len {
            mount_idx = i;
            let em_id = app.mount_ext_map_ids[i];
            if em_id >= 0 && em_id < app.ext_maps.len {
                return site_compiled_extension_map(app, em_id);
            }
            return silly::EMPTY_COMPILED_EXTENSION_MAP;
        }
    }
    return silly::EMPTY_COMPILED_EXTENSION_MAP;
}

fn resolve_fastcgi_doc_root(
    app: SiteApp&,
    mount_idx: i64,
    handler_id: i64,
    mount_root: const u8[:],
) -> const u8[:] {
    if handler_id < app.fastcgi_doc_root_explicit.len && app.fastcgi_doc_root_explicit[handler_id] {
        return app.fastcgi_endpoints[handler_id].document_root[..];
    }
    if mount_idx >= 0 && mount_idx < app.mount_action_ids.len {
        let act_id = app.mount_action_ids[mount_idx];
        if act_id >= 0 && act_id < app.actions.len {
            let doc_id = app.actions[act_id].fastcgi_doc_root_id;
            if doc_id >= 0 && doc_id < app.fastcgi_doc_roots.len {
                return app.fastcgi_doc_roots[doc_id][..];
            }
        }
    }
    return mount_root;
}

fn resolve_fastcgi_send_delegated_uri(app: SiteApp&, mount_idx: i64, handler_id: i64) -> bool {
    if handler_id < app.fastcgi_send_delegated_uri_explicit.len
        && app.fastcgi_send_delegated_uri_explicit[handler_id] {
            return app.fastcgi_endpoints[handler_id].send_delegated_uri;
    }
    if mount_idx >= 0 && mount_idx < app.mount_action_ids.len {
        let act_id = app.mount_action_ids[mount_idx];
        if act_id >= 0 && act_id < app.actions.len
            && app.actions[act_id].fastcgi_send_delegated_uri_set {
                return app.actions[act_id].fastcgi_send_delegated_uri;
        }
    }
    return false;
}

fn finish_fastcgi_sink(
    sink: silly::StreamStart<SiteTransfer>&,
    pending: silly::StreamStart<silly::FastCgiTransfer>&,
) {
    sink.state.kind = SiteTransferKind.FastCgi;
    sink.state.proxy = false;
    sink.state.fastcgi = pending.state;
    sink.selected = pending.selected;
    sink.defer_headers = pending.defer_headers;
    sink.input = pending.input;
    sink.duplex = pending.duplex;
    sink.pending_bytes_max = pending.pending_bytes_max;
}

fn call(
    d: SiteFastCgiDispatcher&,
    ctx: silly::Context<SiteApp, SiteTransfer> & ,
    resolved: silly::ScriptResolution,
) {
    let sink = ctx.stream_start;
    guard sink else {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    var mount_idx: i64 = -1;
    let ext_map = find_dynamic_mount_ext_map(ctx.app, resolved.root.fd, mount_idx);
    if resolved.entry_index < 0 || resolved.entry_index >= ext_map.entries.len {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    let handler_id = ext_map.entries[resolved.entry_index].handler_id;
    if handler_id < 0 || handler_id >= ctx.app.fastcgi_endpoints.len {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    let mount_root: const u8[:] = if mount_idx >= 0 && mount_idx < ctx.app.mount_root_paths.len {
        ctx.app.mount_root_paths[mount_idx][..]
    } else {
        ""
    };
    let doc_root = resolve_fastcgi_doc_root(ctx.app, mount_idx, handler_id, mount_root);
    var script_path: u8[..512] = [];
    if !append_fastcgi_script_path(script_path, mount_root, resolved.local_path[..]) {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    var opts = ctx.app.fastcgi_endpoints[handler_id];
    opts.send_delegated_uri = resolve_fastcgi_send_delegated_uri(ctx.app, mount_idx, handler_id);
    if resolved.script_name.len > 0 && resolved.script_name.len <= 256 {
        opts.script_name.clear();
        opts.script_name.append(resolved.script_name[..]);
    }
    if resolved.path_info.len > 0 && resolved.path_info.len <= 256 {
        opts.path_info.clear();
        opts.path_info.append(resolved.path_info[..]);
    }
    var pending = silly::StreamStart<silly::FastCgiTransfer> {
    };
    var leaf = silly::Context<SiteApp, silly::FastCgiTransfer> {
        request: ctx.request,
        response: ctx.response,
        app: ctx.app,
        informational_output: ctx.informational_output,
        stream_start: pending,
        audit: ctx.audit,
        logger: ctx.logger,
        prefix_attempt: ctx.prefix_attempt,
        prefix_suffix_start: ctx.prefix_suffix_start,
        mount_prefix: ctx.mount_prefix,
        endpoint_cache: ctx.endpoint_cache,
        upstream_headers: ctx.upstream_headers,
        ..
    };
    let err = silly::fastcgi_script_response(
        leaf, opts, script_path[..], doc_root, ctx.app.fastcgi_pool);
    if err != silly::ResponseError.None {
        silly::fail_response(ctx.response, err);
        return;
    }
    finish_fastcgi_sink(sink, pending);
    apply_site_extension_log_env(ctx, ext_map, resolved.local_path[..]);
}

fn handle_fastcgi_site(ctx: silly::Context<SiteApp, silly::FastCgiTransfer> & , route: Route) {
    if ctx.status_view == silly::StatusView.Prometheus {
        let _ = silly::serve_prometheus(ctx);
        return;
    }
    if ctx.status_view != silly::StatusView.None {
        let _ = silly::serve_status(ctx);
        return;
    }
    let action = ctx.app.actions[route];
    if action.connect {
        handle_site_connect(ctx, action);
        return;
    }
    if action.fastcgi_endpoint < 0 || action.fastcgi_endpoint >= ctx.app.fastcgi_endpoints.len {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    let opts = ctx.app.fastcgi_endpoints[action.fastcgi_endpoint];
    let err = silly::fastcgi_response(ctx, opts, ctx.app.fastcgi_pool);
    if err != silly::ResponseError.None {
        silly::fail_response(ctx.response, err);
    }
}

fn start_site_fastcgi(ctx: silly::Context<SiteApp, SiteTransfer> & , action: SiteAction) {
    let sink = ctx.stream_start;
    guard sink else {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    if action.fastcgi_endpoint < 0 || action.fastcgi_endpoint >= ctx.app.fastcgi_endpoints.len {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    var pending = silly::StreamStart<silly::FastCgiTransfer> {
    };
    var leaf = silly::Context<SiteApp, silly::FastCgiTransfer> {
        request: ctx.request,
        response: ctx.response,
        app: ctx.app,
        informational_output: ctx.informational_output,
        stream_start: pending,
        audit: ctx.audit,
        logger: ctx.logger,
        prefix_attempt: ctx.prefix_attempt,
        prefix_suffix_start: ctx.prefix_suffix_start,
        mount_prefix: ctx.mount_prefix,
        endpoint_cache: ctx.endpoint_cache,
        upstream_headers: ctx.upstream_headers,
        ..
    };
    let opts = ctx.app.fastcgi_endpoints[action.fastcgi_endpoint];
    let err = silly::fastcgi_response(leaf, opts, ctx.app.fastcgi_pool);
    if err != silly::ResponseError.None {
        silly::fail_response(ctx.response, err);
        return;
    }
    sink.state.kind = SiteTransferKind.FastCgi;
    sink.state.proxy = false;
    sink.state.mime_map_id = action.mime_map_id;
    sink.state.fastcgi = pending.state;
    sink.selected = pending.selected;
    sink.defer_headers = pending.defer_headers;
    sink.input = pending.input;
    sink.duplex = pending.duplex;
    sink.pending_bytes_max = pending.pending_bytes_max;
}

fn apply_site_fastcgi_mime_metadata(app: SiteApp&, mime_map_id: i64, out: silly::ChunkWriter&) {
    apply_proxy_mime_metadata(app, mime_map_id, out);
}

fn prepare_fastcgi_endpoints(prepared: PreparedSite&, config: Config&) -> PrepareResult {
    for i in config.fastcgi_doc_roots.len {
        prepared.app.fastcgi_doc_roots.push(config.fastcgi_doc_roots[i]);
    }
    for i in config.fastcgi_spawns.len {
        prepared.fastcgi_spawns.push(config.fastcgi_spawns[i]);
        prepared.fastcgi_spawn_endpoint_ids.push(-1);
    }
    for ep_idx in config.fastcgi_endpoints.len {
        let ep = config.fastcgi_endpoints[ep_idx];
        if ep.spawn_index >= 0 && ep.spawn_index < prepared.fastcgi_spawn_endpoint_ids.len {
            prepared.fastcgi_spawn_endpoint_ids[ep.spawn_index] = ep_idx;
        }
        var fcgi_ep = silly::FastCgiEndpoint {
            kind: if ep.kind == FastCgiConnectKind.Unix || ep.spawn_index >= 0 {
                silly::FcgiEndpointKind.Unix
            } else {
                silly::FcgiEndpointKind.Tcp
            },
            port: ep.port as u16,
        };
        fcgi_ep.host.append(ep.host[..]);
        fcgi_ep.unix_path.append(ep.unix_path[..]);
        if ep.kind == FastCgiConnectKind.Tcp && ep.spawn_index < 0 {
            let plan = silly_transport::resolve_endpoints(ep.host, ep.port, true);
            if plan.endpoints.len <= 0 {
                return prepare_failure("failed to resolve fastcgi.connect host");
            }
        }
        var opts = silly::FastCgiOptions {
            endpoint: fcgi_ep,
            endpoint_id: ep_idx as i32,
            io_timeout_ms: ep.io_timeout_ms,
            keepalive_timeout_ms: ep.keepalive_timeout_ms,
            send_delegated_uri: ep.send_delegated_uri,
            ..
        };
        if ep.document_root_explicit && ep.document_root.len <= 512 {
            opts.document_root.append(ep.document_root[..]);
        }
        prepared.app.fastcgi_endpoints.push(opts);
        prepared.app.fastcgi_doc_root_explicit.push(ep.document_root_explicit);
        prepared.app.fastcgi_send_delegated_uri_explicit.push(ep.send_delegated_uri_explicit);
    }
    return PrepareResult {
        ok: true,
    };
}

fn serve_site_fastcgi(
    options: silly::ServerOptions,
    listeners: silly_transport::Descriptor[..4]&,
    wake: silly_transport::Descriptor,
    managed: bool,
    plan: silly::RoutePlan<Route>,
    app: SiteApp&,
) -> silly::ServerResult {
    fn fastcgi_only_step(
        state: silly::FastCgiTransfer&,
        event: silly::StreamEvent,
        out: silly::ChunkWriter&,
    ) -> silly::StreamStep {
        return silly::fastcgi_step(state, event, out);
    }
    return silly::run_controlled_stream_server_set<Route, SiteApp, silly::FastCgiTransfer>(
        options, listeners, wake, managed, plan, app,
        handle_fastcgi_site, fastcgi_only_step, site_lifecycle);
}

fn serve_site_mixed(
    options: silly::ServerOptions,
    listeners: silly_transport::Descriptor[..4]&,
    wake: silly_transport::Descriptor,
    managed: bool,
    plan: silly::RoutePlan<Route>,
    prepared: PreparedSite&,
) -> silly::ServerResult {
    fn site_media(state: silly::StaticTransfer&) {
        apply_site_extension_media(prepared.app, prepared.extensions[..], state);
    }

    fn mixed_step(
        state: SiteTransfer&,
        event: silly::StreamEvent,
        out: silly::ChunkWriter&,
    ) -> silly::StreamStep {
        if state.kind == SiteTransferKind.FastCgi {
            let step = silly::fastcgi_step(state.fastcgi, event, out, prepared.app.fastcgi_pool);
            apply_site_fastcgi_mime_metadata(prepared.app, state.mime_map_id, out);
            return step;
        }
        if state.proxy || state.kind == SiteTransferKind.Proxy {
            let step = silly_client::proxy_step(state.upstream, event, out);
            apply_proxy_mime_metadata(prepared.app, state.mime_map_id, out);
            return step;
        }
        return silly::static_file_step_with_media(
            state.file, event, out, silly::default_file_validator, silly::default_static_policy, site_media);
    }
    return silly::run_controlled_stream_server_set<Route, SiteApp, SiteTransfer>(
        options, listeners, wake, managed, plan, prepared.app,
        handle_mixed_site, mixed_step, site_lifecycle);
}

fn build_fastcgi_spawn_specs(prepared: PreparedSite&, specs: FastCgiSpawnSpec[..16]&) {
    for i in prepared.fastcgi_spawns.len {
        specs.push(FastCgiSpawnSpec {
            command: prepared.fastcgi_spawns[i].command[..],
            user: prepared.fastcgi_spawns[i].user[..],
            drop_user: prepared.fastcgi_spawns[i].has_user,
            ..
        });
    }
}

fn validate_prepared_fastcgi_spawns(prepared: PreparedSite&, identity: ServiceIdentity,
    error_msg: FastCgiErrorBuf&) -> bool {
        if prepared.fastcgi_spawns.len == 0 {
            return true;
        }
        var specs: FastCgiSpawnSpec[..16] = [];
        build_fastcgi_spawn_specs(prepared, specs);
        var resolved: FastCgiSpawnSpec[..16] = [];
        for _ in specs.len {
            resolved.push(FastCgiSpawnSpec {
                ..
            });
        }
        return fastcgi_validate_spawn_users(
            specs[..], identity.uid, identity.gid, identity, resolved[..], error_msg);
    }

fn start_prepared_fastcgi_spawns(prepared: PreparedSite&, identity: ServiceIdentity,
    error_msg: FastCgiErrorBuf&) -> bool {
        if prepared.fastcgi_spawns.len == 0 {
            return true;
        }
        var specs: FastCgiSpawnSpec[..16] = [];
        build_fastcgi_spawn_specs(prepared, specs);
        if !fastcgi_spawn_start_all(prepared.fastcgi_spawn_mgr, specs[..], identity, error_msg) {
            return false;
        }
        for i in prepared.fastcgi_spawn_mgr.count {
            let ep_id = if i < prepared.fastcgi_spawn_endpoint_ids.len {
                prepared.fastcgi_spawn_endpoint_ids[i]
            } else {
                -1
            };
            if ep_id >= 0 && ep_id < prepared.app.fastcgi_endpoints.len {
                let proc = prepared.fastcgi_spawn_mgr.processes[i];
                prepared.app.fastcgi_endpoints[ep_id].endpoint.kind = silly::FcgiEndpointKind.Unix;
                prepared.app.fastcgi_endpoints[ep_id].endpoint.unix_path.clear();
                prepared.app.fastcgi_endpoints[ep_id].endpoint.unix_path.append(
                    proc.sock_buf[0..proc.sock_len]);
            }
        }
        return true;
    }

fn stop_prepared_fastcgi_spawns(prepared: PreparedSite&) {
    if prepared.fastcgi_spawn_mgr.count > 0 {
        fastcgi_spawn_stop_all(prepared.fastcgi_spawn_mgr);
    }
}

fn worker_validate_fastcgi_spawns(path: const u8[:], prepared: PreparedSite&, identity: ServiceIdentity) -> bool {
    var err_msg = default<FastCgiErrorBuf>();
    if !validate_prepared_fastcgi_spawns(prepared, identity, err_msg) {
        write_stderr(str(path, ": ", err_msg.buf[..], " (system error 0)\n"));
        return false;
    }
    return true;
}

fn worker_bind_stage(path: const u8[:], prepared: PreparedSite&, identity: ServiceIdentity,
    managed: bool, check_only: bool, activation: SiteActivation&) -> bool {
        if !managed {
            activation = activate_site(path, prepared, check_only);
        }
        if !activation.ready || check_only || prepared.fastcgi_spawns.len == 0 {
            return activation.ready;
        }
        var err_msg = default<FastCgiErrorBuf>();
        if start_prepared_fastcgi_spawns(prepared, identity, err_msg) {
            return true;
        }
        write_stderr(str(path, ": ", err_msg.buf[..], " (system error 0)\n"));
        if !managed {
            let _ = release_site(path, prepared, activation);
        }
        return false;
    }

fn push_empty_file_mount(prepared: PreparedSite&, action_idx: i64) {
    prepared.app.mounts.push(default<silly::FileMount>());
    prepared.mount_ext_map_ids.push(-1);
    var empty_root: u8[..512] = [];
    prepared.app.mount_root_paths.push(empty_root);
    prepared.app.mount_action_ids.push(action_idx);
}
