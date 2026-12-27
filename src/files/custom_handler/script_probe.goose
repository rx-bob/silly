namespace silly;

import src.files.core.file_metadata;
import src.files.core.file_native;
import src.files.core.file_types;
import src.files.core.files;
import src.files.custom_handler.extension_lookup;
import src.files.custom_handler.extension_types;
import src.files.custom_handler.script_split;
import src.files.mime.mime_types;
import src.files.static.static_files;
import src.files.static.static_lookup;
import src.files.static.static_prefix;
import src.files.static.static_sidecars;
import src.handlers.context;
import src.http.response.http_writer;
import src.streaming.core.stream_contract;

const SCRIPT_MODE_NONE: u8 = 0;
const SCRIPT_MODE_DIRECT: u8 = 1;
const SCRIPT_MODE_WALK: u8 = 2;
const SCRIPT_MODE_INDEX: u8 = 3;

fn script_init_probe<S>(
    sink: StreamStart<S>&,
    mount: FileMount,
    state: StaticTransfer,
    rel_path: const u8[:],
    ext_map: CompiledExtensionMap,
    mode: u8,
) {
    sink.prefix_index.active = true;
    sink.prefix_index.probing = false;
    sink.prefix_index.retrying = false;
    sink.prefix_index.reopening_dir = false;
    sink.prefix_index.resolved = false;
    sink.prefix_index.cursor = 0;
    sink.prefix_index.resolved_index = -1;
    sink.prefix_index.executor = mount.executor;
    sink.prefix_index.root = mount.root;
    sink.prefix_index.dir_list = false;
    sink.prefix_index.gzip = mount.gzip;
    sink.prefix_index.gzip_freshness_ms = mount.gzip_freshness_ms;
    sink.prefix_index.index_list = EMPTY_COMPILED_INDEX_LIST;
    sink.prefix_index.sidecar_mask = SIDECAR_NONE;
    sink.prefix_index.index_compressible_mask = 0;
    script_copy_slice(sink.prefix_index.dir_path, rel_path);
    sink.prefix_index.script_mode = mode;
    sink.prefix_index.script_resolved = false;
    sink.prefix_index.script_split_pos = if mode == SCRIPT_MODE_WALK {
        0
    } else {
        rel_path.len
    };
    sink.prefix_index.script_walk_depth = 0;
    sink.prefix_index.script_entry_index = -1;
    sink.prefix_index.script_handler_id = -1;
    sink.prefix_index.script_has_dynamic = ext_map.has_dynamic;
    sink.prefix_index.script_ext_default_index = ext_map.default_index;
    sink.prefix_index.script_ext_entries.clear();
    for entry in ext_map.entries {
        if sink.prefix_index.script_ext_entries.len < 128 {
            sink.prefix_index.script_ext_entries.push(entry);
        }
    }
    sink.prefix_index.script_metadata = FileMetadata {
    };
}

fn script_respond_405<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&, file: OwnedFile) -> AttemptDisposition {
    reset_prefix_lookup(sink, file);
    begin_response(ctx.response, 405);
    add_header(ctx.response, "Allow", "GET, HEAD");
    prepare_response(ctx.response);
    return AttemptDisposition.Final;
}

fn script_mark_resolved<S>(
    sink: StreamStart<S>&,
    file: OwnedFile,
    split_pos: i64,
    lookup: ExtensionLookupResult,
) -> AttemptDisposition {
    sink.prefix_index.script_metadata = file_metadata(file).metadata;
    close_file(file);
    sink.prefix_index.script_resolved = true;
    sink.prefix_index.script_split_pos = split_pos;
    sink.prefix_index.script_entry_index = lookup.entry_index;
    sink.prefix_index.script_handler_id = lookup.handler_id;
    return AttemptDisposition.Final;
}

fn script_advance_walk<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&) -> AttemptDisposition {
    if sink.prefix_index.script_walk_depth >= SCRIPT_PROBE_SEGMENTS_MAX {
        reset_prefix_lookup(sink, OwnedFile {
        });
        return AttemptDisposition.Declined;
    }
    let next_end = next_script_segment_end(
        sink.prefix_index.dir_path,
        sink.prefix_index.script_split_pos,
    );
    if next_end < 0 {
        reset_prefix_lookup(sink, OwnedFile {
        });
        return AttemptDisposition.Declined;
    }
    sink.prefix_index.script_split_pos = next_end;
    sink.prefix_index.script_walk_depth += 1;
    var encoded: u8[..4096] = [];
    if !encode_probe_relative_path(sink.prefix_index.dir_path[0..next_end], encoded) {
        reset_prefix_lookup(sink, OwnedFile {
        });
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    let opened = open_static_file(sink.prefix_index.executor, sink.prefix_index.root,
        static_relative_path(encoded), StaticLookupOptions {
            gzip: false,
            freshness_ms: 0,
            sidecar_mask: SIDECAR_NONE,
        });
    if !opened.ok {
        reset_prefix_lookup(sink, OwnedFile {
        });
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    sink.prefix_file = opened.file;
    sink.prefix_pending = true;
    return AttemptDisposition.Pending;
}

fn complete_script_direct_dir<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&,
    file: OwnedFile) -> AttemptDisposition {
        let path = route_request_path(ctx.request.target);
        if path[path.len - 1] != '/' {
            return redirect_prefix_directory(ctx, sink, file, path);
        }
        if sink.prefix_index.index_list.entries.len > 0 {
            close_file(file);
            sink.prefix_index.script_mode = SCRIPT_MODE_INDEX;
            sink.prefix_index.probing = true;
            sink.prefix_index.cursor = 0;
            return advance_prefix_index_probe(ctx, sink);
        }
        if !sink.prefix_index.dir_list {
            reset_prefix_lookup(sink, file);
            return AttemptDisposition.Declined;
        }
        if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
            return script_respond_405(ctx, sink, file);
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
        return AttemptDisposition.Final;
    }

fn complete_script_direct<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&, file: OwnedFile) -> AttemptDisposition {
    let result = file_status(file);
    if result.status == FileStatus.Failed {
        if result.error == 24 || result.error == 23 {
            reset_prefix_lookup(sink, file);
            respond_empty(ctx, 503);
            return AttemptDisposition.Final;
        }
        if silly_files_absent(result.error) != 0 {
            reset_prefix_lookup(sink, file);
            return AttemptDisposition.Declined;
        }
        close_file(file);
        sink.prefix_index.script_mode = SCRIPT_MODE_WALK;
        sink.prefix_index.script_split_pos = 0;
        sink.prefix_index.script_walk_depth = 0;
        return script_advance_walk(ctx, sink);
    }
    if result.status != FileStatus.Open {
        reset_prefix_lookup(sink, file);
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    let info = static_file_info(file);
    if !info.ok {
        reset_prefix_lookup(sink, file);
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    if info.directory {
        return complete_script_direct_dir(ctx, sink, file);
    }
    let ext_map = CompiledExtensionMap {
        has_dynamic: sink.prefix_index.script_has_dynamic,
        default_index: sink.prefix_index.script_ext_default_index,
        entries: sink.prefix_index.script_ext_entries,
    };
    let lookup = extension_lookup_path(ext_map, sink.prefix_index.dir_path);
    if lookup.found && lookup.kind == ExtensionHandlerKind.Dynamic {
        return script_mark_resolved(sink, file, sink.prefix_index.dir_path.len, lookup);
    }
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        return script_respond_405(ctx, sink, file);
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
    return AttemptDisposition.Final;
}

fn complete_script_walk<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&, file: OwnedFile) -> AttemptDisposition {
    let result = file_status(file);
    if result.status == FileStatus.Failed {
        if result.error == 24 || result.error == 23 {
            reset_prefix_lookup(sink, file);
            respond_empty(ctx, 503);
            return AttemptDisposition.Final;
        }
        if silly_files_absent(result.error) != 0 {
            reset_prefix_lookup(sink, file);
            return AttemptDisposition.Declined;
        }
        reset_prefix_lookup(sink, file);
        respond_empty(ctx, 403);
        return AttemptDisposition.Final;
    }
    if result.status != FileStatus.Open {
        reset_prefix_lookup(sink, file);
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    let info = static_file_info(file);
    if !info.ok {
        reset_prefix_lookup(sink, file);
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    if info.directory {
        close_file(file);
        return script_advance_walk(ctx, sink);
    }
    let split_pos = sink.prefix_index.script_split_pos;
    let ext_map = CompiledExtensionMap {
        has_dynamic: sink.prefix_index.script_has_dynamic,
        default_index: sink.prefix_index.script_ext_default_index,
        entries: sink.prefix_index.script_ext_entries,
    };
    let lookup = extension_lookup_path(ext_map, sink.prefix_index.dir_path[0..split_pos]);
    if lookup.found && lookup.kind == ExtensionHandlerKind.Dynamic {
        return script_mark_resolved(sink, file, split_pos, lookup);
    }
    reset_prefix_lookup(sink, file);
    return AttemptDisposition.Declined;
}

fn complete_script_prefix_file<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&) -> AttemptDisposition {
    var file = sink.prefix_file;
    sink.prefix_file = OwnedFile {
    };
    if sink.prefix_index.script_mode == SCRIPT_MODE_DIRECT {
        return complete_script_direct(ctx, sink, file);
    }
    return complete_script_walk(ctx, sink, file);
}

fn complete_script_index_hit<A, S>(
    ctx: Context<A, S> & ,
    sink: StreamStart<S>&,
    file: OwnedFile,
    cand_path: const u8[:],
) -> AttemptDisposition {
    let ext_map = CompiledExtensionMap {
        has_dynamic: sink.prefix_index.script_has_dynamic,
        default_index: sink.prefix_index.script_ext_default_index,
        entries: sink.prefix_index.script_ext_entries,
    };
    let lookup = extension_lookup_path(ext_map, cand_path);
    if lookup.found && lookup.kind == ExtensionHandlerKind.Dynamic {
        script_copy_slice(sink.prefix_index.dir_path, cand_path);
        return script_mark_resolved(sink, file, cand_path.len, lookup);
    }
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        return script_respond_405(ctx, sink, file);
    }
    sink.prefix_file = file;
    sink.prefix_index.probing = false;
    sink.prefix_index.resolved = true;
    return AttemptDisposition.Final;
}
