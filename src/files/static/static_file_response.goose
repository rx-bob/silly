namespace silly;

import std;

import src.files.core.file_conditions;
import src.files.core.file_types;
import src.files.mime.mime_lookup;
import src.files.mime.mime_types;
import src.files.static.static_file_ranges;
import src.files.static.static_sidecars;
import src.files.transfer.file_response;
import src.files.transfer.file_transfer;
import src.files.transfer.file_transfer_types;

struct StaticFileOptions {
    content_type: const u8[:] = "",
    charset: const u8[:] = "utf-8",
    etag: const u8[:] = "",
    conditions: bool = true,
    ranges: bool = true,
    ranges_max: i64 = 16,
    pending_bytes_max: i64 = 4096,
    poll_interval_ms: i64 = 1,
    has_mime_map: bool = false,
    mime_map: CompiledMimeMap = EMPTY_COMPILED_MIME_MAP,
    sidecar_policy: SidecarPolicy = SidecarPolicy.Inherit,
    content_encoding: SidecarEncoding = SidecarEncoding.Identity,
    vary_accept_encoding: bool = false,
}

fn static_file_response<A>(ctx: Context<A, FileTransfer> & , file: OwnedFile&, path: u8[:],
    options: StaticFileOptions = StaticFileOptions {
    }) -> ResponseError {
        if options.ranges_max < 1 || options.ranges_max > 16 {
            return ResponseError.InvalidLimits;
        }
        if options.etag.len > 256 || (options.etag.len != 0 && !valid_etag(options.etag)) {
            return ResponseError.InvalidHeader;
        }
        let lookup = resolve_static_file_mime(options, path);
        let mime = lookup.media_type;
        let charset = if mime.len >= 5 && mime[..5] == "text/" && find(mime, ";") < 0 {
            options.charset
        } else {
            ""
        };
        if mime.len > 512 || (charset.len > 0 && (mime.len > 502 || charset.len > 502 - mime.len)) {
            return ResponseError.HeaderBytesLimit;
        }
        let error = file_response(ctx, file, FileOptions {
            content_type: mime,
            charset: charset,
            pending_bytes_max: options.pending_bytes_max,
            poll_interval_ms: options.poll_interval_ms,
            ..
        });
        if error != ResponseError.None {
            return error;
        }
        let sink = ctx.stream_start;
        guard sink else {
            return ResponseError.InvalidState;
        }
        sink.defer_headers = true;
        sink.state.static_metadata = true;
        sink.state.configured_etag.append(options.etag);
        sink.state.conditional = options.conditions && (ctx.request.method == "GET" || ctx.request.method == "HEAD");
        capture_file_conditions(sink.state, ctx.request);
        sink.state.range_enabled = options.ranges;
        sink.state.ranges_max = options.ranges_max;
        sink.state.mime_compressible = lookup.attributes.is_compressible;
        sink.state.mime_priority = lookup.attributes.priority;
        if options.content_encoding != SidecarEncoding.Identity {
            sink.state.content_encoding.append(sidecar_header_value(options.content_encoding));
        }
        sink.state.content_type.append(mime);
        if charset.len != 0 {
            sink.state.content_type.append(str("; charset=", charset));
        }
        capture_file_ranges(sink.state, ctx.request);
        return ResponseError.None;
    }

fn capture_file_conditions(state: FileTransfer&, request: Request) {
    var values = header_values(request, "If-None-Match");

    while true {
        let value = next_header(values);
        if !value.present {
            break;
        }
        if state.none_match_present {
            if state.none_match.len == state.none_match.cap {
                state.none_match_valid = false;
            } else {
                state.none_match.push(',');
            }
        }
        state.none_match_present = true;
        if value.value.len > state.none_match.cap - state.none_match.len {
            state.none_match_valid = false;
        } else if state.none_match_valid {
            state.none_match.append(value.value);
        }
    }
    var dates = header_values(request, "If-Modified-Since");
    let first = next_header(dates);
    let second = next_header(dates);
    if first.present && !second.present && first.value.len <= state.modified_since.cap {
        state.modified_since.append(first.value);
    }
}

fn resolve_static_file_mime(options: StaticFileOptions, path: u8[:]) -> MimeLookupResult {
    if options.content_type.len != 0 {
        return MimeLookupResult {
            media_type: options.content_type,
            attributes: default_mime_attributes(options.content_type),
            matched: true,
        };
    }
    if options.has_mime_map {
        return mime_lookup_path(options.mime_map, path);
    }
    return mime_lookup_default_path(path);
}

fn static_mime(path: u8[:]) -> const u8[:] {
    return mime_lookup_default_path(path).media_type;
}
