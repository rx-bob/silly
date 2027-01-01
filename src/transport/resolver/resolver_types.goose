namespace silly;

import src.transport.listen_endpoints;
import src.transport.transport;

const RESOLVER_THREADS_DEFAULT: i64 = 32;
const RESOLVER_THREADS_MAX: i64 = 64;
const RESOLVER_PENDING_DEFAULT: i64 = 128;
const RESOLVER_PENDING_MAX: i64 = 256;
const RESOLVER_TIMEOUT_DEFAULT_MS: i64 = 5000;
const RESOLVER_TIMEOUT_MAX_MS: i64 = 300000;
const RESOLVER_ENDPOINTS_MAX: i64 = 16;
const RESOLVER_HOST_MAX: i64 = 253;

struct ResolverOptions {
    max_threads: i64 = RESOLVER_THREADS_DEFAULT,
    max_pending: i64 = RESOLVER_PENDING_DEFAULT,
    timeout_ms: i64 = RESOLVER_TIMEOUT_DEFAULT_MS,
    external_wake_fd: i32 = -1,
}

enum ResolverInitError {
    None,
    InvalidOptions,
    AlreadyActive,
    WakePairFailed,
}

struct ResolverInitResult {
    ok: bool = false,
    error: ResolverInitError = ResolverInitError.None,
    system_error: i32 = 0,
}

enum ResolverStatus {
    Ok,
    InvalidHost,
    InvalidPort,
    QueueFull,
    NotActive,
    Timeout,
    ResolutionFailed,
    EmptyResult,
    Cancelled,
}

enum ResolverSubmitKind {
    Immediate,
    Pending,
    Rejected,
}

struct ResolverTicket {
    epoch: u64 = 0,
    slot_id: i32 = -1,
    generation: u64 = 0,
}

struct ResolverSubmitResult {
    kind: ResolverSubmitKind = ResolverSubmitKind.Rejected,
    status: ResolverStatus = ResolverStatus.InvalidHost,
    ticket: ResolverTicket = ResolverTicket {
    },
    endpoint: silly_transport::Endpoint = silly_transport::Endpoint {
    },
}

struct ResolverEvent {
    ticket: ResolverTicket = ResolverTicket {
    },
    user_data: i64 = 0,
    status: ResolverStatus = ResolverStatus.Ok,
    resolver_error: i32 = 0,
    system_error: i32 = 0,
    endpoints: silly_transport::Endpoint[..RESOLVER_ENDPOINTS_MAX] = [],
    truncated: bool = false,
}

struct ResolverAuthority {
    ok: bool = false,
    status: ResolverStatus = ResolverStatus.InvalidHost,
    host: u8[..RESOLVER_HOST_MAX] = [],
    port: i32 = 0,
}

enum HostClassify {
    Invalid,
    Numeric,
    Hostname,
}

struct ResolveOutput {
    status: ResolverStatus = ResolverStatus.Ok,
    resolver_error: i32 = 0,
    system_error: i32 = 0,
    endpoints: silly_transport::Endpoint[..RESOLVER_ENDPOINTS_MAX] = [],
    truncated: bool = false,
}

struct DefaultResolverTag {
}

struct ResolverTask<Tag> {
    stop: bool = false,
    epoch: u64 = 0,
    slot_id: i32 = -1,
    generation: u64 = 0,
    port: i32 = 0,
    deadline_ms: i64 = 0,
    host: u8[..RESOLVER_HOST_MAX] = [],
}

struct ResolverCompletion<Tag> {
    epoch: u64 = 0,
    slot_id: i32 = -1,
    generation: u64 = 0,
    status: ResolverStatus = ResolverStatus.Ok,
    resolver_error: i32 = 0,
    system_error: i32 = 0,
    endpoints: silly_transport::Endpoint[..RESOLVER_ENDPOINTS_MAX] = [],
    truncated: bool = false,
}

struct ResolverLease<Tag> {
    held: bool = true,
}

struct ResolverEpoch<Tag> {
    next_epoch: u64 = 1,
}

struct ResolverWorkerStart {
    epoch: u64 = 0,
    wake_writer_fd: i32 = -1,
}

enum ResolverSlotState {
    Free,
    Queued,
    Dispatched,
}

struct ResolverSlot {
    state: ResolverSlotState = ResolverSlotState.Free,
    generation: u64 = 0,
    port: i32 = 0,
    deadline_ms: i64 = 0,
    user_data: i64 = 0,
    prev_queued: i32 = -1,
    next_queued: i32 = -1,
    host: u8[..RESOLVER_HOST_MAX] = [],
}

struct Resolver<Tag> {
    active: bool = false,
    epoch: u64 = 0,
    options: ResolverOptions = ResolverOptions {
    },
    slot_count: i32 = 0,
    active_count: i32 = 0,
    queued_count: i32 = 0,
    dispatched_active_count: i32 = 0,
    worker_in_flight: i32 = 0,
    spawned_workers: i32 = 0,
    queued_head: i32 = -1,
    queued_tail: i32 = -1,
    free_top: i32 = 0,
    wake_owned: bool = false,
    wake_reader: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    wake_writer: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    slots: ResolverSlot[RESOLVER_PENDING_MAX] = [ResolverSlot {
    }; RESOLVER_PENDING_MAX],
    free_stack: i32[RESOLVER_PENDING_MAX] = [0; RESOLVER_PENDING_MAX],
    worker_threads: i64[RESOLVER_THREADS_MAX] = [0; RESOLVER_THREADS_MAX],
}

type AsyncResolver = Resolver<DefaultResolverTag>;

fn valid_resolver_options(options: ResolverOptions) -> bool {
    return options.max_threads >= 1 && options.max_threads <= RESOLVER_THREADS_MAX
        && options.max_pending >= 1 && options.max_pending <= RESOLVER_PENDING_MAX
        && options.timeout_ms >= 1 && options.timeout_ms <= RESOLVER_TIMEOUT_MAX_MS;
}
