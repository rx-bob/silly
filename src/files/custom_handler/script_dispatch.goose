namespace silly;

import src.files.core.file_types;
import src.files.core.files;
import src.files.custom_handler.extension_lookup;
import src.files.custom_handler.extension_types;
import src.files.custom_handler.script_probe;
import src.files.custom_handler.script_split;
import src.files.index.index_probe;
import src.files.mime.mime_types;
import src.files.static.static_files;
import src.files.static.static_lookup;
import src.files.static.static_prefix;
import src.files.static.static_sidecars;
import src.handlers.context;
import src.handlers.endpoint;
import src.http.response.http_writer;
import src.policy.header_rewrite.header_rewrite_types;
import src.policy.request_env.request_env_types;
import src.response.informational;
import src.routing.types.route_match;
import src.streaming.core.stream_contract;

struct ScriptInvoke<D> {
    script: ScriptResolution,
}

fn script_invoke_handler<A, S, D>(ctx: Context<A, S> & , invoke: ScriptInvoke<D>) {
    var d = D {
    };
    d.call(ctx, invoke.script);
}

fn script_dispatch_call<A, S, D>(
    ctx: Context<A, S> & ,
    script: ScriptResolution,
    offer: InformationalOffer?,
    merged_env: RequestEnvView,
) {
    if offer {
        var local_offer = InformationalOffer {
            state: offer.state,
            bytes: offer.bytes,
            configured_fields: offer.configured_fields,
            configured_bytes: offer.configured_bytes,
            rewrite_early: offer.rewrite_early,
            access_env: offer.access_env,
            informational_active: offer.informational_active,
            request_env: merged_env,
            redirect_slot: offer.redirect_slot,
            orig_target: offer.orig_target,
            orig_host: offer.orig_host,
            delegated_host: offer.delegated_host,
            skip_acl: offer.skip_acl,
            skip_auth: offer.skip_auth,
            skip_dos: offer.skip_dos,
            dos_now_ms: offer.dos_now_ms,
            dos_tables: offer.dos_tables,
            dos_slots: offer.dos_slots,
            auth_user: offer.auth_user,
            auth_type: offer.auth_type,
            access_telemetry_ref: offer.access_telemetry_ref,
        };
        var local_ctx = ctx;
        local_ctx.informational_output .= local_offer;
        endpoint(local_ctx, ScriptInvoke<D> {
            script: script,
        }, script_invoke_handler);
        ctx.attempt_disposition = local_ctx.attempt_disposition;
        if ctx.attempt_disposition == AttemptDisposition.Declined {
            return from silly::endpoint;
        }
    } else if merged_env.commands.len > 0 {
        var dummy_info = InformationalOutput {
        };
        var local_offer = InformationalOffer {
            state: dummy_info,
            bytes: EMPTY_INFORMATIONAL_STORAGE,
            informational_active: false,
            request_env: merged_env,
        };
        var local_ctx = ctx;
        local_ctx.informational_output .= local_offer;
        endpoint(local_ctx, ScriptInvoke<D> {
            script: script,
        }, script_invoke_handler);
        ctx.attempt_disposition = local_ctx.attempt_disposition;
        if ctx.attempt_disposition == AttemptDisposition.Declined {
            return from silly::endpoint;
        }
    } else {
        var d = D {
        };
        d.call(ctx, script);
    }
}

fn script_dispatch_resolved<A, S, D>(
    ctx: Context<A, S> & ,
    sink: StreamStart<S>&,
    mount: FileMount,
    ext_map: CompiledExtensionMap,
) {
    let mount_prefix = route_request_path(ctx.request.target)[0..ctx.prefix_suffix_start];
    var script = ScriptResolution {
    };
    split_script_path_info(
        mount_prefix,
        sink.prefix_index.dir_path,
        sink.prefix_index.script_split_pos,
        ctx.request.target,
        script,
    );
    script.matched = true;
    script.handler_id = sink.prefix_index.script_handler_id;
    script.entry_index = sink.prefix_index.script_entry_index;
    script.root = mount.root;
    script.metadata = sink.prefix_index.script_metadata;
    var local_cmds: HeaderRewriteCommand[..64] = [];
    var local_bytes: u8[..4096] = [];
    var base_env = RequestEnvView {
    };
    let offer = ctx.informational_output;
    if offer {
        base_env = offer.request_env;
    }
    var merged_env = base_env;
    if script.entry_index >= 0 && script.entry_index < ext_map.entries.len {
        let entry = ext_map.entries[script.entry_index];
        script.env_start = entry.env_start;
        script.env_count = entry.env_count;
        merged_env = merge_extension_request_env(
            base_env,
            ext_map,
            entry,
            local_cmds,
            local_bytes,
        );
    }
    sink.prefix_index = PrefixIndexProbe {
    };
    script_dispatch_call<A, S, D>(ctx, script, offer, merged_env);
}

fn script_finish_static_direct<A, S>(
    ctx: Context<A, S> & ,
    sink: StreamStart<S>&,
    file: OwnedFile,
) {
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        reset_prefix_lookup(sink, file);
        begin_response(ctx.response, 405);
        add_header(ctx.response, "Allow", "GET, HEAD");
        prepare_response(ctx.response);
        return;
    }
    sink.prefix_index = PrefixIndexProbe {
    };
    let selected = start_stream(ctx, 200, sink.state);
    if selected != ResponseError.None {
        close_file(file);
        sink.state = default<S>();
        fail_response(ctx.response, selected);
    } else {
        sink.defer_headers = true;
    }
}

fn script_resolve_index_candidate<A, S, D, W>(
    ctx: Context<A, S> & ,
    sink: StreamStart<S>&,
    mount: FileMount,
    ext_map: CompiledExtensionMap,
) {
    let idx = sink.prefix_index.resolved_index;
    var cand: u8[..4096] = [];
    if idx < 0 || idx >= sink.prefix_index.index_list.entries.len
        || !index_build_candidate_path(cand, sink.prefix_index.dir_path,
        sink.prefix_index.index_list.entries[idx].name) {
            var file = sink.prefix_file;
            sink.prefix_file = OwnedFile {
            };
            reset_prefix_lookup(sink, file);
            fail_response(ctx.response, ResponseError.Application);
            return;
        }
    let lookup = extension_lookup_path(ext_map, cand);
    if lookup.found && lookup.kind == ExtensionHandlerKind.Dynamic {
        var file = sink.prefix_file;
        sink.prefix_file = OwnedFile {
        };
        close_file(file);
        sink.state = default<S>();
        script_copy_slice(sink.prefix_index.dir_path, cand);
        sink.prefix_index.script_split_pos = cand.len;
        sink.prefix_index.script_entry_index = lookup.entry_index;
        sink.prefix_index.script_handler_id = lookup.handler_id;
        script_dispatch_resolved<A, S, D>(ctx, sink, mount, ext_map);
        return;
    }
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        var file = sink.prefix_file;
        sink.prefix_file = OwnedFile {
        };
        reset_prefix_lookup(sink, file);
        begin_response(ctx.response, 405);
        add_header(ctx.response, "Allow", "GET, HEAD");
        prepare_response(ctx.response);
        return;
    }
    finish_resolved_prefix_index<A, S, W>(ctx, sink, mount);
}

fn script_resolve_candidate<A, S, D, W>(
    ctx: Context<A, S> & ,
    sink: StreamStart<S>&,
    mount: FileMount,
    ext_map: CompiledExtensionMap,
) {
    if sink.prefix_index.script_mode == SCRIPT_MODE_INDEX {
        script_resolve_index_candidate<A, S, D, W>(ctx, sink, mount, ext_map);
        return;
    }
    var file = sink.prefix_file;
    sink.prefix_file = OwnedFile {
    };
    let split_pos = sink.prefix_index.script_split_pos;
    let lookup = extension_lookup_path(ext_map, sink.prefix_index.dir_path[0..split_pos]);
    if lookup.found && lookup.kind == ExtensionHandlerKind.Dynamic {
        close_file(file);
        sink.state = default<S>();
        sink.prefix_index.script_entry_index = lookup.entry_index;
        sink.prefix_index.script_handler_id = lookup.handler_id;
        script_dispatch_resolved<A, S, D>(ctx, sink, mount, ext_map);
        return;
    }
    if sink.prefix_index.script_mode == SCRIPT_MODE_WALK {
        reset_prefix_lookup(sink, file);
        decline(ctx);
    }
    script_finish_static_direct(ctx, sink, file);
}

fn script_start_walk<A, S, W>(
    ctx: Context<A, S> & ,
    sink: StreamStart<S>&,
    mount: FileMount,
    rel_path: const u8[:],
    state: StaticTransfer,
) {
    let next_end = next_script_segment_end(rel_path, 0);
    if next_end < 0 {
        sink.prefix_index = PrefixIndexProbe {
        };
        respond_empty(ctx, 400);
        return;
    }
    sink.prefix_index.script_split_pos = next_end;
    sink.prefix_index.script_walk_depth = 1;
    var encoded: u8[..4096] = [];
    if !encode_probe_relative_path(rel_path[0..next_end], encoded) {
        sink.prefix_index = PrefixIndexProbe {
        };
        fail_response(ctx.response, ResponseError.Application);
        return;
    }
    let opened = open_static_file(mount.executor, mount.root, static_relative_path(encoded),
        StaticLookupOptions {
            gzip: false,
            freshness_ms: 0,
            sidecar_mask: SIDECAR_NONE,
        });
    if !opened.ok {
        sink.prefix_index = PrefixIndexProbe {
        };
        fail_response(ctx.response, ResponseError.Application);
        return;
    }
    sink.prefix_file = opened.file;
    var w = W {
    };
    sink.state = w.wrap(state);
    sink.pending_bytes_max = 4096;
    sink.prefix_pending = true;
    ctx.attempt_disposition = AttemptDisposition.Pending;
}

fn script_start_direct<A, S, W>(ctx: Context<A, S> & , sink: StreamStart<S>&, mount: FileMount,
    rel_path: const u8[:], state: StaticTransfer, effective_mask: u8) {
        var encoded: u8[..4096] = [];
        if !encode_probe_relative_path(rel_path, encoded) {
            sink.prefix_index = PrefixIndexProbe {
            };
            fail_response(ctx.response, ResponseError.Application);
            return;
        }
        let opened = open_static_file(mount.executor, mount.root, static_relative_path(encoded),
            StaticLookupOptions {
                gzip: false,
                freshness_ms: mount.gzip_freshness_ms,
                sidecar_mask: effective_mask,
            });
        if !opened.ok {
            sink.prefix_index = PrefixIndexProbe {
            };
            fail_response(ctx.response, ResponseError.Application);
            return;
        }
        let lookup = opened.file;
        var staged = StreamStart<StaticTransfer> {
        };
        let error = stage_static_file_stream(ctx, state, opened.file, staged);
        if error != ResponseError.None {
            sink.prefix_index = PrefixIndexProbe {
            };
            fail_response(ctx.response, error);
            return;
        }
        sink.prefix_file = lookup;
        var w = W {
        };
        sink.state = w.wrap(staged.state);
        sink.pending_bytes_max = staged.pending_bytes_max;
        sink.prefix_pending = true;
        ctx.attempt_disposition = AttemptDisposition.Pending;
    }

fn try_static_mount_dispatch<A, S, D, W>(
    ctx: Context<A, S> & ,
    mount: FileMount,
    ext_map: CompiledExtensionMap,
    has_mime_map: bool = false,
    mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP,
) {
    let sink = ctx.stream_start;
    let body_ok = if ext_map.has_dynamic {
        match ctx.request.body_state {
            Failed => false,
            _ => true,
        }
    } else {
        static_prefix_buffered(ctx.request.body_state)
    };
    guard sink else {
        fail_response(ctx.response, ResponseError.InvalidState);
        return;
    }
    if !clean_prefix_attempt(ctx) || !valid_file_mount(mount) || !body_ok {
        fail_response(ctx.response, ResponseError.InvalidState);
        return;
    }
    if sink.prefix_index.resolved {
        finish_resolved_prefix_index<A, S, W>(ctx, sink, mount);
        return;
    }
    if sink.prefix_index.script_resolved {
        script_resolve_candidate<A, S, D, W>(ctx, sink, mount, ext_map);
        return;
    }
    let path = route_request_path(ctx.request.target);
    let offset = ctx.prefix_suffix_start;
    if !mount_suffix_boundary(path, offset) || ctx.request.target.len > 8192 {
        respond_empty(ctx, 400);
        return;
    }
    var rel_path: u8[..4096] = [];
    var has_double_slash = false;
    if normalize_script_request_path(ctx.request.target, path[0..offset], rel_path, has_double_slash)
        != ScriptPathStatus.Valid {
            respond_empty(ctx, 400);
            return;
    }
    var state = StaticTransfer {
        mount: mount,
        ..
    };
    state.path.append(rel_path);
    state.target.append(ctx.request.target);
    capture_static_encoding(state, ctx);
    let direct_lookup = extension_lookup_path(ext_map, rel_path);
    let direct_dynamic = direct_lookup.found && direct_lookup.kind == ExtensionHandlerKind.Dynamic;
    let start_mode = if has_double_slash {
        SCRIPT_MODE_WALK
    } else {
        SCRIPT_MODE_DIRECT
    };
    let effective_mask = if direct_dynamic || start_mode == SCRIPT_MODE_WALK {
        SIDECAR_NONE
    } else {
        sidecar_mask_for_path(state.sidecar_mask, state.path, has_mime_map, mime_map)
    };
    script_init_probe(sink, state, ext_map.has_dynamic, start_mode, has_mime_map, mime_map);
    if start_mode == SCRIPT_MODE_WALK {
        script_start_walk<A, S, W>(ctx, sink, mount, rel_path, state);
        return;
    }
    script_start_direct<A, S, W>(ctx, sink, mount, rel_path, state, effective_mask);
}

struct ScriptIdentityWrap {
}

fn wrap(w: ScriptIdentityWrap, state: StaticTransfer) -> StaticTransfer {
    return state;
}

fn try_static_mount_with_handlers<A, D>(
    ctx: Context<A, StaticTransfer> & ,
    mount: FileMount,
    ext_map: CompiledExtensionMap,
    has_mime_map: bool = false,
    mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP,
) {
    if !ext_map.has_dynamic {
        try_static_mount_inner(ctx, mount, has_mime_map, mime_map);
        return;
    }
    try_static_mount_dispatch<A, StaticTransfer, D, ScriptIdentityWrap>(
        ctx,
        mount,
        ext_map,
        has_mime_map,
        mime_map,
    );
}
