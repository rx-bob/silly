namespace silly;

import src.files.core.file_types;
import src.files.index.index_types;
import src.files.mime.mime_types;
import src.files.static.static_sidecars;
import src.files.transfer.file_transfer_types;

enum DirectoryPolicy {
    Reject,
    List
}
enum MissingFilePolicy {
    Reject,
    RootListing
}
enum StaticLookupKind {
    Directory,
    Missing
}
enum StaticActionKind {
    Reject,
    List,
    ServePath
}
enum StaticPhase {
    Lookup,
    Retry,
    Listing,
    File,
    Inline,
    IndexProbe,
    IndexRetry
}

struct StaticExtension {
    suffix: u8[..256] = [],
    media: u8[..480] = [],
}

struct FileMount {
    extension_start: i64 = 0,
    extension_count: i64 = 0,
    executor: FileExecutor = FileExecutor {
    },
    root: FileRoot = FileRoot {
    },
    directory_policy: DirectoryPolicy = DirectoryPolicy.Reject,
    missing_policy: MissingFilePolicy = MissingFilePolicy.Reject,
    gzip: bool = true,
    gzip_freshness_ms: i64 = 0,
    entries_max: i64 = 128,
    listing_bytes_max: i64 = 32768,
    output_bytes_max: i64 = 32768,
    fallbacks_max: i64 = 4,
    pending_bytes_max: i64 = 4096,
    ranges: bool = true,
    ranges_max: i64 = 16,
    mime_map_id: i64 = -1,
    index_list_id: i64 = -1,
    index_files: CompiledIndexList = EMPTY_COMPILED_INDEX_LIST,
    sidecar_policy: SidecarPolicy = SidecarPolicy.Inherit,
}
struct StaticLookupEvent {
    kind: StaticLookupKind,
    path: u8[..4096] = [],
    error: i32 = 0,
    mount: FileMount = FileMount {
    },
    hops: i64 = 0,
}
struct StaticAction {
    kind: StaticActionKind = StaticActionKind.Reject,
    path: u8[..4096] = [],
    status: i32 = 404,
}
struct StaticTransfer {
    mount: FileMount = FileMount {
    },
    transfer: FileTransfer = FileTransfer {
    },
    path: u8[..4096] = [],
    target: u8[..8192] = [],
    phase: StaticPhase = StaticPhase.Lookup,
    hops: i64 = 0,
    gzip_allowed: bool = false,
    identity_allowed: bool = true,
    status: i32 = 200,
    body: u8[..32768] = [],
    sent: i64 = 0,
    published: bool = false,
    location: u8[..8192] = [],
    index_cursor: i64 = 0,
    index_dir_len: i64 = 0,
    index_exhausted: bool = false,
    sidecar_mask: u8 = 0,
    vary_accept_encoding: bool = false,
}

fn file_mount_with_sidecars(mount: FileMount, policy: SidecarPolicy) -> FileMount {
    var out = mount;
    out.sidecar_policy = policy;
    return out;
}

fn file_mount_with_index(mount: FileMount, index_files: CompiledIndexList) -> FileMount {
    var out = mount;
    out.index_files = index_files;
    return out;
}

fn file_mount_with_default_index(mount: FileMount) -> FileMount {
    return file_mount_with_index(mount, DEFAULT_COMPILED_INDEX_LIST);
}

fn default_static_policy(event: StaticLookupEvent) -> StaticAction {
    var action = StaticAction {
    };
    if event.kind == StaticLookupKind.Directory && event.mount.directory_policy == DirectoryPolicy.List {
        action.kind = StaticActionKind.List;
    } else if event.kind == StaticLookupKind.Missing && event.mount.missing_policy == MissingFilePolicy.RootListing {
        action.kind = StaticActionKind.ServePath;
        action.path.append("/");
    }
    return action;
}
