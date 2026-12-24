namespace silly;

import std;

import src.files.core.directory_html;
import src.files.core.file_metadata;
import src.files.core.file_types;
import src.files.core.files;
import src.files.index.index_probe;
import src.files.index.index_types;
import src.files.mime.mime_lookup;
import src.files.mime.mime_types;
import src.files.static.static_file_response;
import src.files.static.static_files;
import src.files.static.static_files_types;
import src.files.static.static_lookup;
import src.files.static.static_sidecars;
import src.files.transfer.file_transfer;

fn static_file_step(state: StaticTransfer&, event: StreamEvent, out: ChunkWriter&) -> StreamStep {
    return static_file_step_with_policy(state, event, out, default_file_validator, default_static_policy);
}

fn static_file_step_with_policy<V, P>(state: StaticTransfer&, event: StreamEvent,
    out: ChunkWriter&) -> StreamStep {
        return static_file_step_with_media(state, event, out, V, P, default_static_media);
    }

fn default_static_media(state: StaticTransfer&) {
    let lookup = mime_lookup_default_path(state.path);
    state.transfer.content_type.append(lookup.media_type);
    state.transfer.mime_compressible = lookup.attributes.is_compressible;
    state.transfer.mime_priority = lookup.attributes.priority;
}

fn static_file_step_with_media<V, P, M>(state: StaticTransfer&, event: StreamEvent,
    out: ChunkWriter&) -> StreamStep {
        if event == StreamEvent.Cancelled {
            finish_file_transfer(state.transfer);
            return StreamStep.Done;
        }
        if event != StreamEvent.Ready || out.used != 0 {
            return StreamStep.Failed {
                reason: StreamError.InvalidStep
            };
        }
        if state.phase == StaticPhase.Inline {
            return static_inline_step(state, out);
        }
        if state.phase == StaticPhase.File {
            return file_step_with_validator(state.transfer, event, out, V);
        }
        if state.phase == StaticPhase.Retry {
            return retry_static_lookup(state);
        }
        if state.phase == StaticPhase.IndexRetry {
            return retry_static_index_probe(state);
        }
        let result = file_status(state.transfer.file);
        if result.status == FileStatus.Pending {
            return file_wait(state.transfer);
        }
        if state.phase == StaticPhase.Listing {
            if result.status == FileStatus.Failed {
                return static_reject(state, 500);
            }
            return complete_static_listing(state);
        }
        if state.phase == StaticPhase.IndexProbe {
            if result.status == FileStatus.Open {
                let probe_info = static_file_info(state.transfer.file);
                if probe_info.ok && !probe_info.directory {
                    return start_static_regular_file(state, event, out, probe_info, V, M);
                }
            }
            close_file(state.transfer.file);
            state.index_cursor += 1;
            return advance_static_index_probe(state);
        }
        if result.status == FileStatus.Failed {
            return apply_static_policy(state, StaticLookupKind.Missing, result.error, P);
        }
        let info = static_file_info(state.transfer.file);
        if !info.ok {
            return static_reject(state, 500);
        }
        if info.directory {
            if state.hops == 0 && state.path[state.path.len - 1] != '/' {
                return static_slash_redirect(state);
            }
            if !state.index_exhausted && state.mount.index_files.entries.len > 0 {
                state.index_dir_len = state.path.len;
                state.index_cursor = 0;
                close_file(state.transfer.file);
                return advance_static_index_probe(state);
            }
            return apply_static_policy(state, StaticLookupKind.Directory, 0, P);
        }
        return start_static_regular_file(state, event, out, info, V, M);
    }

fn start_static_regular_file<V, M>(state: StaticTransfer&, event: StreamEvent,
    out: ChunkWriter&, info: StaticFileInfo) -> StreamStep {
        let compressed = info.encoding != SidecarEncoding.Identity;
        if !compressed && !state.identity_allowed {
            return static_reject(state, 406);
        }
        let metadata = out.metadata;
        guard metadata else {
            return StreamStep.Failed {
                reason: StreamError.InvalidStep
            };
        }
        state.transfer.content_type.clear();
        M(state);
        metadata.vary_accept_encoding = sidecar_policy_mask(state.mount.sidecar_policy, state.mount.gzip) != 0
            && state.transfer.mime_compressible;
        metadata.suppress_content_encoding = true;
        if compressed {
            state.transfer.content_encoding.append(sidecar_header_value(info.encoding));
        } else if info.gunzip {
            state.transfer.gunzip.enabled = true;
            state.transfer.range_enabled = false;
        }
        if state.transfer.content_type.len >= 5 && state.transfer.content_type[..5] == "text/" &&
            find(state.transfer.content_type, ";") < 0 {
                state.transfer.content_type.append("; charset=utf-8");
        }
        metadata.content_type = state.transfer.content_type;
        metadata.mime_compressible = state.transfer.mime_compressible;
        metadata.mime_priority = state.transfer.mime_priority;
        state.phase = StaticPhase.File;
        return file_step_with_validator(state.transfer, event, out, V);
    }

fn advance_static_index_probe(state: StaticTransfer&) -> StreamStep {
    var dir_copy: u8[..4096] = [];
    dir_copy.append(state.path[..state.index_dir_len]);
    while state.index_cursor < state.mount.index_files.entries.len {
        var cand: u8[..4096] = [];
        let name = state.mount.index_files.entries[state.index_cursor].name;
        if !index_build_candidate_path(cand, dir_copy, name) {
            state.index_cursor += 1;
            continue;
        }
        state.path.clear();
        state.path.append(cand);
        let cand_mask = sidecar_mask_for_path(
            state.sidecar_mask,
            state.path,
            false,
            EMPTY_COMPILED_MIME_MAP,
        );
        let opened = open_static_file(state.mount.executor, state.mount.root, static_relative_path(state.path),
            StaticLookupOptions {
                gzip: false,
                freshness_ms: state.mount.gzip_freshness_ms,
                sidecar_mask: cand_mask,
            });
        if opened.ok {
            state.transfer.file = opened.file;
            state.phase = StaticPhase.IndexProbe;
            return file_wait(state.transfer);
        }
        if static_file_retryable(opened.error) {
            state.phase = StaticPhase.IndexRetry;
            return file_wait(state.transfer);
        }
        state.index_cursor += 1;
    }
    state.path.clear();
    state.path.append(dir_copy);
    state.index_exhausted = true;
    state.phase = StaticPhase.Retry;
    return file_wait(state.transfer);
}

fn retry_static_index_probe(state: StaticTransfer&) -> StreamStep {
    let cand_mask = sidecar_mask_for_path(
        state.sidecar_mask,
        state.path,
        false,
        EMPTY_COMPILED_MIME_MAP,
    );
    let opened = open_static_file(state.mount.executor, state.mount.root, static_relative_path(state.path),
        StaticLookupOptions {
            gzip: false,
            freshness_ms: state.mount.gzip_freshness_ms,
            sidecar_mask: cand_mask,
        });
    if opened.ok {
        state.transfer.file = opened.file;
        state.phase = StaticPhase.IndexProbe;
        return file_wait(state.transfer);
    }
    if static_file_retryable(opened.error) {
        return file_wait(state.transfer);
    }
    state.index_cursor += 1;
    return advance_static_index_probe(state);
}

fn apply_static_policy<P>(state: StaticTransfer&, kind: StaticLookupKind, error: i32) -> StreamStep {
    let action = P(StaticLookupEvent {
        kind: kind,
        path: state.path,
        error: error,
        mount: state.mount,
        hops: state.hops
    });
    if action.kind == StaticActionKind.Reject {
        return static_reject(state, if action.status >= 400 && action.status <= 599 {
            action.status
        } else {
            500
        });
    }
    if action.kind == StaticActionKind.List {
        if kind != StaticLookupKind.Directory {
            return static_reject(state, 404);
        }
        if !state.identity_allowed {
            return static_reject(state, 406);
        }
        let queued = list_file_directory(state.transfer.file, state.mount.entries_max, state.mount.listing_bytes_max);
        if !queued.ok {
            return static_reject(state, 500);
        }
        state.phase = StaticPhase.Listing;
        return file_wait(state.transfer);
    }
    if state.hops >= state.mount.fallbacks_max || action.path.len == 0 {
        return static_reject(state, 500);
    }
    close_file(state.transfer.file);
    state.path.clear();
    if action.path[0] != '/' {
        if action.path.len == state.path.cap {
            return static_reject(state, 500);
        }
        state.path.push('/');
    }
    state.path.append(action.path);
    state.hops += 1;
    state.phase = StaticPhase.Retry;
    return file_wait(state.transfer);
}

fn retry_static_lookup(state: StaticTransfer&) -> StreamStep {
    let retry_mask = sidecar_mask_for_path(
        state.sidecar_mask,
        state.path,
        false,
        EMPTY_COMPILED_MIME_MAP,
    );
    let opened = open_static_file(state.mount.executor, state.mount.root, static_relative_path(state.path),
        StaticLookupOptions {
            gzip: false,
            freshness_ms: state.mount.gzip_freshness_ms,
            sidecar_mask: retry_mask,
        });
    if !opened.ok {
        if static_file_retryable(opened.error) {
            return file_wait(state.transfer);
        }
        return static_reject(state, 500);
    }
    state.transfer.file = opened.file;
    state.phase = StaticPhase.Lookup;
    return file_wait(state.transfer);
}

fn static_reject(state: StaticTransfer&, status: i32) -> StreamStep {
    finish_file_transfer(state.transfer);
    state.status = status;
    state.phase = StaticPhase.Inline;
    return StreamStep.Wait {
        wake: Wake.Ready
    };
}

fn static_slash_redirect(state: StaticTransfer&) -> StreamStep {
    var location: u8[>..] = [];
    if directory_redirect(location, state.target, state.location.cap) != ResponseError.None {
        return static_reject(state, 400);
    }
    state.location.append(location);
    return static_reject(state, 302);
}

fn complete_static_listing(state: StaticTransfer&) -> StreamStep {
    var records: u8[32768] = [0; 32768];
    let result = take_directory_listing(state.transfer.file, records);
    if !result.ok {
        return static_reject(state, 500);
    }
    var html: u8[>..] = [];
    var listing_path: u8[>..] = [];
    listing_path.append(state.path);
    if listing_path[listing_path.len - 1] != '/' {
        listing_path.push('/');
    }
    let rendered = directory_listing(html, records[..result.count], listing_path, state.mount.output_bytes_max);
    if rendered != ResponseError.None {
        return static_reject(state, 500);
    }
    state.body.append(html);
    return static_reject(state, 200);
}

fn static_inline_step(state: StaticTransfer&, out: ChunkWriter&) -> StreamStep {
    if !state.published {
        let metadata = out.metadata;
        guard metadata else {
            return StreamStep.Failed {
                reason: StreamError.InvalidStep
            };
        }
        metadata.status = state.status;
        metadata.representation_length = state.body.len;
        metadata.content_type.append("text/html; charset=utf-8");
        metadata.mime_compressible = true;
        metadata.mime_priority = MimePriority.Normal;
        metadata.location = state.location;
        metadata.vary_accept_encoding = true;
        metadata.suppress_content_encoding = true;
        metadata.ready = true;
        state.published = true;
        return StreamStep.Wait {
            wake: Wake.Ready
        };
    }
    if state.sent == state.body.len {
        return StreamStep.Done;
    }
    let count = min(out.bytes.len, state.body.len - state.sent);
    if count <= 0 || !append(out, state.body[state.sent..state.sent + count]) {
        return StreamStep.Failed {
            reason: StreamError.OutputLimit
        };
    }
    state.sent += count;
    return StreamStep.Chunk {
        flush: false,
        next: Wake.Ready
    };
}
