namespace silly;

import src.files.core.file_metadata;
import src.files.core.file_native;
import src.files.core.file_types;
import src.files.core.files;
import src.files.custom_handler.script_split;
import src.files.mime.mime_types;
import src.files.static.static_files;
import src.files.static.static_lookup;
import src.files.static.static_prefix;
import src.files.static.static_sidecars;
import src.handlers.context;
import src.handlers.endpoint;
import src.http.response.http_writer;
import src.routing.types.route_match;
import src.streaming.core.stream_contract;

const SCRIPT_MODE_NONE: u8 = 0;
const SCRIPT_MODE_DIRECT: u8 = 1;
const SCRIPT_MODE_WALK: u8 = 2;
const SCRIPT_MODE_INDEX: u8 = 3;

fn script_init_probe<S>(
    sink: StreamStart<S>&,
    state: StaticTransfer,
    has_dynamic: bool,
    mode: u8,
    has_mime_map: bool = false,
    mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP,
) {
    let mount = state.mount;
    var comp_mask: u64 = 0;
    for i in mount.index_files.entries.len {
        if sidecar_path_compressible(mount.index_files.entries[i].name, has_mime_map, mime_map) {
            comp_mask |= (1 as u64) << (i as u64);
        }
    }
    sink.prefix_index.active = true;
    sink.prefix_index.probing = false;
    sink.prefix_index.retrying = false;
    sink.prefix_index.reopening_dir = false;
    sink.prefix_index.resolved = false;
    sink.prefix_index.cursor = 0;
    sink.prefix_index.resolved_index = -1;
    sink.prefix_index.executor = mount.executor;
    sink.prefix_index.root = mount.root;
    sink.prefix_index.dir_list = mount.directory_policy == DirectoryPolicy.List;
    sink.prefix_index.gzip = state.gzip_allowed;
    sink.prefix_index.gzip_freshness_ms = mount.gzip_freshness_ms;
    sink.prefix_index.index_list = mount.index_files;
    sink.prefix_index.sidecar_mask = state.sidecar_mask;
    sink.prefix_index.index_compressible_mask = comp_mask;
    script_copy_slice(sink.prefix_index.dir_path, state.path);
    sink.prefix_index.script_mode = mode;
    sink.prefix_index.script_resolved = false;
    sink.prefix_index.script_split_pos = if mode == SCRIPT_MODE_WALK {
        0
    } else {
        state.path.len
    };
    sink.prefix_index.script_walk_depth = 0;
    sink.prefix_index.script_entry_index = -1;
    sink.prefix_index.script_handler_id = -1;
    sink.prefix_index.script_has_dynamic = has_dynamic;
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

fn script_mark_candidate<S>(
    sink: StreamStart<S>&,
    file: OwnedFile,
    split_pos: i64,
) -> AttemptDisposition {
    sink.prefix_index.script_metadata = file_metadata(file).metadata;
    sink.prefix_file = file;
    sink.prefix_index.probing = false;
    sink.prefix_index.script_resolved = true;
    sink.prefix_index.script_split_pos = split_pos;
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
    return script_mark_candidate(sink, file, sink.prefix_index.dir_path.len);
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
    return script_mark_candidate(sink, file, sink.prefix_index.script_split_pos);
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
    sink.prefix_index.resolved_index = sink.prefix_index.cursor;
    return script_mark_candidate(sink, file, cand_path.len);
}
