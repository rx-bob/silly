namespace silly;

import std;

import src.files.core.files;
import src.files.custom_handler.script_probe;
import src.files.index.index_probe;
import src.files.index.index_types;
import src.files.mime.mime_types;
import src.files.static.static_files;
import src.files.static.static_lookup;
import src.files.static.static_native;
import src.files.static.static_sidecars;
import src.routing.types.route_match;

fn static_path_hex(byte: u8) -> i32 {
    if byte >= '0' && byte <= '9' {
        return byte - '0';
    }
    if byte >= 'a' && byte <= 'f' {
        return (byte - 'a') + 10;
    }
    if byte >= 'A' && byte <= 'F' {
        return (byte - 'A') + 10;
    }
    return -1;
}

fn valid_mount_raw_path(path: u8[:]) -> bool {
    if path.len == 0 || path[0] != '/' || path.len > 4096 {
        return false;
    }
    if path.len == 1 {
        return true;
    }
    var cursor: i64 = 1;
    var count: i64 = 0;
    var dots: i64 = 0;
    while cursor < path.len {
        var byte = path[cursor];
        cursor += 1;
        if byte == '/' {
            if count == 0 || (dots == count && count <= 2) {
                return false;
            }
            count = 0;
            dots = 0;
            if cursor == path.len {
                return true;
            }
            continue;
        }
        if byte == '%' {
            if path.len - cursor < 2 {
                return false;
            }
            let high = static_path_hex(path[cursor]);
            let low = static_path_hex(path[cursor + 1]);
            if high < 0 || low < 0 {
                return false;
            }
            byte = (high * 16 + low) as u8;
            cursor += 2;
            if byte == '/' {
                return false;
            }
        }
        if byte < 32 || byte == 127 || byte == '\\' {
            return false;
        }
        count += 1;
        if byte == '.' {
            dots += 1;
        }
    }
    return count > 0 && !(dots == count && count <= 2);
}

fn mount_suffix_boundary(path: u8[:], offset: i64) -> bool {
    return offset >= 0 && offset <= path.len
        && (offset == path.len || path[offset] == '/' || (offset > 0 && path[offset - 1] == '/'));
}

fn stage_static_file_stream<A, S>(ctx: Context<A, S> & , state: StaticTransfer, file: OwnedFile,
    staged: StreamStart<StaticTransfer>&) -> ResponseError {
        var copy = state;
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = Response {
            limits: ctx.response.limits,
            header_fields: fields,
            header_bytes: headers,
            output: output,
            ..
        };
        var file_ctx = Context<A, StaticTransfer> {
            request: ctx.request,
            response: response,
            app: ctx.app,
            stream_start: staged,
            ..
        };
        return select_static_file_stream(file_ctx, copy, file);
    }

fn finish_resolved_prefix_index<A, S, W>(ctx: Context<A, S> & , sink: StreamStart<S>&,
    mount: FileMount) {
        var state = StaticTransfer {
            mount: mount,
            ..
        };
        if sink.prefix_index.resolved_index >= 0
            && sink.prefix_index.resolved_index < sink.prefix_index.index_list.entries.len {
                let name = sink.prefix_index.index_list.entries[sink.prefix_index.resolved_index].name;
                if !index_build_candidate_path(state.path, sink.prefix_index.dir_path, name) {
                    close_file(sink.prefix_file);
                    sink.prefix_file = OwnedFile {
                    };
                    sink.prefix_index = PrefixIndexProbe {
                    };
                    fail_response(ctx.response, ResponseError.Application);
                    return;
                }
        } else {
            state.path.append(sink.prefix_index.dir_path);
            state.index_exhausted = true;
        }
        state.target.append(ctx.request.target);
        capture_static_encoding(state, ctx);
        var file = sink.prefix_file;
        sink.prefix_file = OwnedFile {
        };
        sink.prefix_index = PrefixIndexProbe {
        };
        var staged = StreamStart<StaticTransfer> {
        };
        let error = stage_static_file_stream(ctx, state, file, staged);
        if error != ResponseError.None {
            fail_response(ctx.response, error);
            return;
        }
        let wrapper = W {
        };
        let selected = start_stream(ctx, 200, wrapper.wrap(staged.state));
        if selected != ResponseError.None {
            close_file(staged.state.transfer.file);
            fail_response(ctx.response, selected);
        }
    }

struct StaticPrefixIdentityWrap {
}

fn wrap(w: StaticPrefixIdentityWrap, state: StaticTransfer) -> StaticTransfer {
    return state;
}

fn init_prefix_index_probe(sink: StreamStart<StaticTransfer>&, mount: FileMount, state: StaticTransfer&,
    has_mime_map: bool = false, mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP) {
        if index_path_ends_with_slash(state.path) {
            var comp_mask: u64 = 0;
            for i in mount.index_files.entries.len {
                if sidecar_path_compressible(mount.index_files.entries[i].name, has_mime_map, mime_map) {
                    comp_mask |= (1 as u64) << (i as u64);
                }
            }
            var probe = PrefixIndexProbe {
                active: true,
                executor: mount.executor,
                root: mount.root,
                dir_list: mount.directory_policy == DirectoryPolicy.List,
                gzip: state.gzip_allowed,
                gzip_freshness_ms: mount.gzip_freshness_ms,
                index_list: mount.index_files,
                sidecar_mask: state.sidecar_mask,
                index_compressible_mask: comp_mask,
                ..
            };
            probe.dir_path.append(state.path);
            sink.prefix_index = probe;
        } else {
            sink.prefix_index = PrefixIndexProbe {
            };
        }
    }

fn try_static_mount_inner<A>(ctx: Context<A, StaticTransfer> & , mount: FileMount,
    has_mime_map: bool = false, mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP) {
        let sink = ctx.stream_start;
        if !sink || !clean_prefix_attempt(ctx) || !valid_file_mount(mount)
            || !static_prefix_buffered(ctx.request.body_state) {
                fail_response(ctx.response, ResponseError.InvalidState);
                return;
        }
        if sink.prefix_index.resolved {
            finish_resolved_prefix_index<A, StaticTransfer, StaticPrefixIdentityWrap>(ctx, sink, mount);
            return;
        }
        let path = route_request_path(ctx.request.target);
        let offset = ctx.prefix_suffix_start;
        if !valid_mount_raw_path(path) || !mount_suffix_boundary(path, offset)
            || ctx.request.target.len > 8192 {
                respond_empty(ctx, 400);
                return;
        }
        let suffix = path[offset..];
        var state = StaticTransfer {
            mount: mount,
            ..
        };
        if suffix.len == 0 || suffix[0] != '/' {
            state.path.push('/');
        }
        state.path.append(suffix);
        state.target.append(ctx.request.target);
        capture_static_encoding(state, ctx);
        let effective_mask = sidecar_mask_for_path(
            state.sidecar_mask,
            state.path,
            has_mime_map,
            mime_map,
        );
        var opened = open_static_file(mount.executor, mount.root, static_relative_path(state.path),
            StaticLookupOptions {
                gzip: false,
                freshness_ms: mount.gzip_freshness_ms,
                sidecar_mask: effective_mask,
            });
        if !opened.ok {
            fail_response(ctx.response, ResponseError.Application);
            return;
        }
        let lookup = opened.file;
        var staged = StreamStart<StaticTransfer> {
        };
        let error = stage_static_file_stream(ctx, state, opened.file, staged);
        if error != ResponseError.None {
            fail_response(ctx.response, error);
            return;
        }
        init_prefix_index_probe(sink, mount, state, has_mime_map, mime_map);
        sink.prefix_file = lookup;
        sink.state = staged.state;
        sink.pending_bytes_max = staged.pending_bytes_max;
        sink.prefix_pending = true;
        ctx.attempt_disposition = AttemptDisposition.Pending;
    }

fn try_static_mount<A>(ctx: Context<A, StaticTransfer> & , mount: FileMount,
    has_mime_map: bool = false, mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP) {
        try_static_mount_inner(ctx, mount, has_mime_map, mime_map);
        return from silly::endpoint;
    }

fn advance_prefix_index_probe<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&) -> AttemptDisposition {
    while sink.prefix_index.cursor < sink.prefix_index.index_list.entries.len {
        var cand: u8[..4096] = [];
        let name = sink.prefix_index.index_list.entries[sink.prefix_index.cursor].name;
        if !index_build_candidate_path(cand, sink.prefix_index.dir_path, name) {
            sink.prefix_index.cursor += 1;
            continue;
        }
        let compressible = ((sink.prefix_index.index_compressible_mask >> (sink.prefix_index.cursor as u64)) & 1) != 0;
        let cand_mask = if compressible {
            sink.prefix_index.sidecar_mask
        } else {
            SIDECAR_NONE
        };
        let opened = open_static_file(sink.prefix_index.executor, sink.prefix_index.root,
            static_relative_path(cand), StaticLookupOptions {
                gzip: false,
                freshness_ms: sink.prefix_index.gzip_freshness_ms,
                sidecar_mask: cand_mask,
            });
        if opened.ok {
            sink.prefix_file = opened.file;
            sink.prefix_pending = true;
            return AttemptDisposition.Pending;
        }
        if static_file_retryable(opened.error) {
            sink.prefix_index.retrying = true;
            sink.prefix_pending = true;
            return AttemptDisposition.Pending;
        }
        sink.prefix_index.cursor += 1;
    }
    if !sink.prefix_index.dir_list {
        sink.prefix_index = PrefixIndexProbe {
        };
        sink.state = default<S>();
        return AttemptDisposition.Declined;
    }
    let reopened = open_static_file(sink.prefix_index.executor, sink.prefix_index.root,
        static_relative_path(sink.prefix_index.dir_path), StaticLookupOptions {
            gzip: false,
            freshness_ms: sink.prefix_index.gzip_freshness_ms,
            sidecar_mask: SIDECAR_NONE,
        });
    if reopened.ok {
        sink.prefix_file = reopened.file;
        sink.prefix_index.reopening_dir = true;
        sink.prefix_pending = true;
        return AttemptDisposition.Pending;
    }
    if static_file_retryable(reopened.error) {
        sink.prefix_index.retrying = true;
        sink.prefix_pending = true;
        return AttemptDisposition.Pending;
    }
    sink.prefix_index = PrefixIndexProbe {
    };
    sink.state = default<S>();
    fail_response(ctx.response, ResponseError.Application);
    return AttemptDisposition.Final;
}

fn complete_prefix_index_probe<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&) -> AttemptDisposition {
    if sink.prefix_index.retrying {
        sink.prefix_index.retrying = false;
        return advance_prefix_index_probe(ctx, sink);
    }
    var file = sink.prefix_file;
    sink.prefix_file = OwnedFile {
    };
    let result = file_status(file);
    if sink.prefix_index.reopening_dir {
        sink.prefix_index.reopening_dir = false;
        if result.status == FileStatus.Open {
            sink.prefix_file = file;
            sink.prefix_index.probing = false;
            sink.prefix_index.resolved = true;
            sink.prefix_index.resolved_index = -1;
            return AttemptDisposition.Final;
        }
        close_file(file);
        sink.prefix_index = PrefixIndexProbe {
        };
        sink.state = default<S>();
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    if result.status == FileStatus.Open {
        let info = static_file_info(file);
        if info.ok && !info.directory {
            if sink.prefix_index.script_has_dynamic {
                var cand: u8[..4096] = [];
                let name = sink.prefix_index.index_list.entries[sink.prefix_index.cursor].name;
                index_build_candidate_path(cand, sink.prefix_index.dir_path, name);
                return complete_script_index_hit(ctx, sink, file, cand);
            }
            sink.prefix_file = file;
            sink.prefix_index.probing = false;
            sink.prefix_index.resolved = true;
            sink.prefix_index.resolved_index = sink.prefix_index.cursor;
            return AttemptDisposition.Final;
        }
    }
    close_file(file);
    sink.prefix_index.cursor += 1;
    return advance_prefix_index_probe(ctx, sink);
}

fn reset_prefix_lookup<S>(sink: StreamStart<S>&, file: OwnedFile) {
    close_file(file);
    sink.prefix_index = PrefixIndexProbe {
    };
    sink.state = default<S>();
}

fn redirect_prefix_directory<A, S>(ctx: Context<A, S> & , sink: StreamStart<S>&, file: OwnedFile,
    path: u8[:]) -> AttemptDisposition {
        reset_prefix_lookup(sink, file);
        var location: u8[>..] = [];
        let target = prefix_redirect_target(ctx.request.target, path);
        if directory_redirect(location, target, 8192) != ResponseError.None {
            respond_empty(ctx, 400);
        } else {
            respond_redirect(ctx, 301, location);
        }
        return AttemptDisposition.Final;
    }

fn complete_prefix_file<A, S>(ctx: Context<A, S> & ) -> AttemptDisposition {
    let sink = ctx.stream_start;
    guard sink else {
        fail_response(ctx.response, ResponseError.InvalidState);
        return AttemptDisposition.Final;
    }
    if sink.prefix_index.probing {
        return complete_prefix_index_probe(ctx, sink);
    }
    if sink.prefix_index.script_mode != SCRIPT_MODE_NONE {
        return complete_script_prefix_file(ctx, sink);
    }
    var file = sink.prefix_file;
    sink.prefix_file = OwnedFile {
    };
    let result = file_status(file);
    if result.status == FileStatus.Failed && silly_files_absent(result.error) != 0 {
        reset_prefix_lookup(sink, file);
        return AttemptDisposition.Declined;
    }
    if result.status != FileStatus.Open {
        reset_prefix_lookup(sink, file);
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        reset_prefix_lookup(sink, file);
        begin_response(ctx.response, 405);
        add_header(ctx.response, "Allow", "GET, HEAD");
        prepare_response(ctx.response);
        return AttemptDisposition.Final;
    }
    let info = static_file_info(file);
    let path = route_request_path(ctx.request.target);
    if info.ok && info.directory && path[path.len - 1] != '/' {
        return redirect_prefix_directory(ctx, sink, file, path);
    }
    if !info.ok {
        reset_prefix_lookup(sink, file);
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    if info.directory && sink.prefix_index.active {
        if sink.prefix_index.index_list.entries.len > 0 {
            close_file(file);
            sink.prefix_index.probing = true;
            sink.prefix_index.cursor = 0;
            return advance_prefix_index_probe(ctx, sink);
        }
        if !sink.prefix_index.dir_list {
            reset_prefix_lookup(sink, file);
            return AttemptDisposition.Declined;
        }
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

fn prefix_redirect_target(raw: u8[:], path: u8[:]) -> u8[>..] {
    var visible: u8[>..] = [];
    visible.append(path);
    let query = find(raw, "?");
    if query >= 0 {
        visible.append(raw[query..]);
    }
    return visible;
}

fn static_prefix_buffered(body: RequestBody) -> bool {
    return match body {
        Buffered _ => true,
        _ => false,
    };
}
