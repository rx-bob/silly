namespace silly;

import src.files.core.file_metadata;
import src.files.core.file_types;
import src.files.custom_handler.extension_types;
import src.files.index.index_types;
import src.streaming.metadata.stream_metadata_types;

enum StreamError {
    OutputLimit,
    Input,
    Transport,
    InvalidStep,
    Cancelled,
}

enum StreamEvent {
    Ready,
    Input {
        bytes: const u8[:],
    },
    InputEnd,
    InputFailed {
        reason: StreamError,
    },
    Cancelled,
}

enum Wake {
    Ready,
    Input,
    InputAfter {
        delay_ms: i64,
    },
    After {
        delay_ms: i64,
    },
}

enum StreamStep {
    Chunk {
        flush: bool,
        next: Wake,
    },
    Wait {
        wake: Wake,
    },
    Done,
    Failed {
        reason: StreamError,
    },
}

struct StreamFailureResponse {
    selected: bool = false,
    status: i32 = 502,
    content_type: u8[..128] = [],
    body: u8[..4096] = [],
}

struct ChunkWriter {
    bytes: u8[:],
    used: i64 = 0,
    trailer_added: bool = false,
    trailer_failed: bool = false,
    metadata: StreamMetadata? = null,
    failure: StreamFailureResponse? = null,
    informational_offer: InformationalOffer? = null,
}

struct PrefixIndexProbe {
    active: bool = false,
    probing: bool = false,
    retrying: bool = false,
    reopening_dir: bool = false,
    resolved: bool = false,
    cursor: i64 = 0,
    resolved_index: i64 = -1,
    executor: FileExecutor = FileExecutor {
    },
    root: FileRoot = FileRoot {
    },
    dir_list: bool = false,
    gzip: bool = false,
    gzip_freshness_ms: i64 = 0,
    dir_path: u8[..4096] = [],
    index_list: CompiledIndexList = EMPTY_COMPILED_INDEX_LIST,
    sidecar_mask: u8 = 0,
    index_compressible_mask: u64 = 0,
    script_mode: u8 = 0,
    script_resolved: bool = false,
    script_split_pos: i64 = -1,
    script_walk_depth: i64 = 0,
    script_entry_index: i64 = -1,
    script_handler_id: i64 = -1,
    script_has_dynamic: bool = false,
    script_ext_default_index: i64 = -1,
    script_ext_entries: ExtensionHandlerEntry[..128] = [],
    script_metadata: FileMetadata = FileMetadata {
    },
}

struct StreamStart<S> {
    prefix_pending: bool = false,
    prefix_resume: bool = false,
    prefix_action: i64 = -1,
    prefix_file: OwnedFile = OwnedFile {
    },
    selected: bool = false,
    pending_bytes_max: i64 = 4096,
    input: bool = false,
    duplex: bool = false,
    defer_headers: bool = false,
    state: S = default<S>(),
    prefix_index: PrefixIndexProbe = PrefixIndexProbe {
    },
}

fn append(out: ChunkWriter&, bytes: u8[:]) -> bool {
    if out.used < 0 || out.used > out.bytes.len || bytes.len > out.bytes.len - out.used {
        return false;
    }
    for index in bytes.len {
        out.bytes[out.used + index] = bytes[index];
    }
    out.used += bytes.len;
    return true;
}

fn valid_wake(wake: Wake) -> bool {
    match wake {
        After timer => {
            return timer.delay_ms >= 0;
        },
        InputAfter timer => {
            return timer.delay_ms >= 0;
        },
        _ => {
            return true;
        },
    }
}

fn input_wake(wake: Wake) -> bool {
    match wake {
        Input => {
            return true;
        },
        InputAfter _ => {
            return true;
        },
        _ => {
            return false;
        },
    }
}

fn add_trailer(out: ChunkWriter&, name: u8[:], value: u8[:]) -> bool {
    let metadata = out.metadata;
    guard metadata else {
        out.trailer_failed = true;
        return false;
    }
    if !store_stream_trailer(metadata, name, value, false) {
        out.trailer_failed = true;
        return false;
    }
    out.trailer_added = true;
    return true;
}

fn declare_trailer(out: ChunkWriter&, name: u8[:]) -> bool {
    let metadata = out.metadata;
    guard metadata else {
        out.trailer_failed = true;
        return false;
    }
    if !store_stream_trailer(metadata, name, "", true) {
        out.trailer_failed = true;
        return false;
    }
    return true;
}

fn store_stream_trailer(metadata: StreamMetadata&, name: u8[:], value: u8[:], declared: bool) -> bool {
    if !response_trailer_allowed(name) || !valid_header_value(value) {
        return false;
    }
    let start = metadata.header_fields.len - metadata.trailer_count;
    let index = response_trailer_index(metadata.header_fields[start..], metadata.header_bytes, name);
    if declared && index >= 0 {
        return true;
    }
    let remaining = min(metadata.header_bytes.cap, metadata.trailer_limit_bytes) - metadata.header_bytes.len;
    if index >= 0 && metadata.header_fields[start + index].value_bytes == -1 {
        if value.len > remaining {
            return false;
        }
        var field = metadata.header_fields[start + index];
        field.value_start = metadata.header_bytes.len;
        field.value_bytes = value.len;
        metadata.header_bytes.append(value);
        for next in start + index + 1..metadata.header_fields.len {
            metadata.header_fields[next - 1] = metadata.header_fields[next];
        }
        metadata.header_fields[metadata.header_fields.len - 1] = field;
        return true;
    }
    if metadata.header_fields.len >= min(metadata.header_fields.cap, metadata.trailer_limit_count)
        || remaining < name.len || value.len > remaining - name.len {
            return false;
    }
    metadata.header_fields.push(HeaderField {
        name_start: metadata.header_bytes.len,
        name_bytes: name.len,
        value_start: metadata.header_bytes.len + name.len,
        value_bytes: if declared {
            -1
        } else {
            value.len
        },
    });
    metadata.header_bytes.append(name);
    metadata.header_bytes.append(value);
    metadata.trailer_count += 1;
    return true;
}
