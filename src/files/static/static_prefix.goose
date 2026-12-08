namespace silly;

import std;

import src.files.core.files;
import src.files.static.static_files;
import src.files.static.static_lookup;
import src.files.static.static_native;
import src.routing.types.route_match;

// Keep rooted file validation separate from normalized routing.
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
            byte = (high * 16 + low)as u8;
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

fn try_static_mount<A>(ctx: Context<A, StaticTransfer> & , mount: FileMount) {
    let sink = ctx.stream_start;
    if !sink || !clean_prefix_attempt(ctx) || !valid_file_mount(mount)
        || !static_prefix_buffered(ctx.request.body_state) {
        fail_response(ctx.response, ResponseError.InvalidState);
        return from silly::endpoint;
    }
    let path = route_request_path(ctx.request.target);
    let offset = ctx.prefix_suffix_start;
    if !valid_mount_raw_path(path) || !mount_suffix_boundary(path, offset)
        || ctx.request.target.len > 8192 {
        respond_empty(ctx, 400);
        return from silly::endpoint;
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
    var opened = open_static_file(mount.executor, mount.root, static_relative_path(state.path),
        StaticLookupOptions {
            gzip: state.gzip_allowed,
            freshness_ms: mount.gzip_freshness_ms,
        });
    if !opened.ok {
        fail_response(ctx.response, ResponseError.Application);
        return from silly::endpoint;
    }
    // Prepare only private transfer metadata. The response visible to the
    // handler remains empty while the executor owns the lookup.
    let lookup = opened.file;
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
    var staged = StreamStart<StaticTransfer> {
    };
    var file_ctx = Context<A, StaticTransfer> {
        request: ctx.request,
        response: response,
        app: ctx.app,
        stream_start: staged,
        ..
    };
    let error = select_static_file_stream(file_ctx, state, opened.file);
    if error != ResponseError.None {
        fail_response(ctx.response, error);
        return from silly::endpoint;
    }
    // While parked, prefix_file owns the token. The prepared transfer metadata
    // is not live until a hit transfers ownership to the ordinary stream.
    sink.prefix_file = lookup;
    sink.state = staged.state;
    sink.pending_bytes_max = staged.pending_bytes_max;
    sink.prefix_pending = true;
    ctx.attempt_disposition = AttemptDisposition.Pending;
    return from silly::endpoint;
}

fn complete_prefix_file<A, S>(ctx: Context<A, S> & ) -> AttemptDisposition {
    let sink = ctx.stream_start;
    guard sink else {
        fail_response(ctx.response, ResponseError.InvalidState);
        return AttemptDisposition.Final;
    }
    var file = sink.prefix_file;
    sink.prefix_file = OwnedFile {
    };
    let result = file_status(file);
    if result.status == FileStatus.Failed && silly_files_absent(result.error) != 0 {
        close_file(file);
        sink.state = default<S>();
        return AttemptDisposition.Declined;
    }
    if result.status != FileStatus.Open {
        close_file(file);
        sink.state = default<S>();
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        close_file(file);
        sink.state = default<S>();
        begin_response(ctx.response, 405);
        add_header(ctx.response, "Allow", "GET, HEAD");
        prepare_response(ctx.response);
        return AttemptDisposition.Final;
    }
    let info = static_file_info(file);
    let path = route_request_path(ctx.request.target);
    if info.ok && info.directory && path[path.len - 1] != '/' {
        close_file(file);
        sink.state = default<S>();
        var location: u8[>..] = [];
        let target = prefix_redirect_target(ctx.request.target, path);
        if directory_redirect(location, target, 8192) != ResponseError.None {
            respond_empty(ctx, 400);
        } else {
            respond_redirect(ctx, 301, location);
        }
        return AttemptDisposition.Final;
    }
    if !info.ok {
        close_file(file);
        sink.state = default<S>();
        fail_response(ctx.response, ResponseError.Application);
        return AttemptDisposition.Final;
    }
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
