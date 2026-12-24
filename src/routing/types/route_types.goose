namespace silly;

import src.observability.access_log.types;
import src.observability.status.options;
import src.policy.header_rewrite.header_rewrite_types;

enum BodyMode {
    Buffered,
    Streamed,
}
struct RouteOptions {
    execution: ExecutionClass = ExecutionClass.Inherit,
    body: BodyMode = BodyMode.Buffered,
    body_bytes_max: i64 = -1,
}
struct RoutePolicy {
    head_from_get: bool = false,
    automatic_options: bool = false,
    method_not_allowed: bool = false,
}
struct RouteLimits {
    routes_max: i64 = 1024,
    path_bytes_max: i64 = 8192,
    segments_max: i64 = 128,
    captures_max: i64 = 32,
    storage_bytes_max: i64 = 1048576,
    compiled_segments_max: i64 = 16384,
    method_bytes_max: i64 = 32,
    response_policies_max: i64 = 128,
    header_rewrites_max: i64 = 128,
    header_rewrite_commands_max: i64 = 16384,
    header_rewrite_line_bytes_max: i64 = 16384,
    host_scopes_max: i64 = 8,
    host_bindings_max: i64 = 16,
    host_bytes_max: i64 = 255,
    access_logs_max: i64 = 256,
    access_log_scopes_max: i64 = 512,
    prefix_actions_max: i64 = 4096,
    prefix_chain_actions_max: i64 = 64,
}

const HOST_SCOPES_MAX = 32;
const HOST_BINDINGS_MAX = 128;
const HOST_LISTENERS_MAX = 4;

const HOST_LISTENER_IMPLICIT = 0;

enum RouteError {
    None,
    InvalidLimits,
    InvalidMethod,
    InvalidPath,
    InvalidCapture,
    WildcardPlacement,
    DuplicateCapture,
    DuplicateRoute,
    AmbiguousCapture,
    RouteLimit,
    PathLimit,
    SegmentLimit,
    CaptureLimit,
    StorageLimit,
    UnsupportedOptions,
    AlreadyPrepared,
    InvalidPolicy,
    InvalidAccessLog,
    PolicyLimit,
    InvalidHost,
    DuplicateHost,
    UnknownHost,
    MultipleDefaults,
    InvalidListener,
    HostScopeLimit,
    HostBindingLimit,
    PrefixActionLimit,
    PrefixChainLimit,
    DuplicatePrefix,
    EmptyPrefixChain,
}
struct RouteIssue {
    error: RouteError = RouteError.None,
    route_id: i64 = -1,
    conflicting_route_id: i64 = -1,
    access_log_directive: i64 = -1,
    access_log_token: u8[..32] = [],
    access_log_token_bytes: i64 = 0,
}
enum RouteSegmentKind {
    Literal,
    Capture,
    CatchAll,
}
struct RouteSegment {
    kind: RouteSegmentKind = RouteSegmentKind.Literal,
    start: i64,
    bytes: i64,
}
struct RouteEntry<R> {
    method_start: i64,
    method_bytes: i64,
    path_start: i64,
    path_bytes: i64,
    segment_start: i64,
    segment_count: i64,
    captures: i64,
    status_view: StatusView = StatusView.None,
    status_modules: i64 = 0,
    action: R,
    options: RouteOptions,
    policy: RoutePolicy = RoutePolicy {
    },
    response_policy: i64 = -1,
    server_timing: ServerTiming = ServerTiming.Off,
    early_start: i64 = 0,
    early_count: i64 = 0,
    scope: i64 = 0,
    scope_next: i64 = -1,
    is_prefix: bool = false,
    prefix_action_start: i64 = -1,
    prefix_action_count: i64 = 0,
    redirect_url_start: i64 = -1,
    redirect_url_bytes: i64 = 0,
    redirect_flags: i32 = 0,
}

struct HostScope {
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    first_route: i64 = -1,
    last_route: i64 = -1,
    route_count: i64 = 0,
    prefix_start: i64 = 0,
    prefix_count: i64 = 0,
}
enum HostPatternKind {
    Exact,
    Wildcard,
}

struct HostBinding {
    listener_id: i64 = HOST_LISTENER_IMPLICIT,
    kind: HostPatternKind = HostPatternKind.Exact,
    key_start: i64 = 0,
    key_bytes: i64 = 0,
    label_count: i64 = 0,
    port: i64 = -1,
    scope: i64 = 0,
}

struct ListenerHostIndex {
    binding_start: i64 = 0,
    binding_count: i64 = 0,
    default_scope: i64 = -1,
    has_default: bool = false,
}
enum HostSelectStatus {
    MatchedBinding,
    DefaultScope,
    LegacyScope,
    Unmatched,
}
struct HostSelection {
    status: HostSelectStatus = HostSelectStatus.Unmatched,
    scope: i64 = -1,
    binding_id: i64 = -1,
}

struct HostContext {
    listener_id: i64 = HOST_LISTENER_IMPLICIT,
    authority: const u8[:] = "",
    port: i64 = -1,
}

struct HostDeclaration {
    listener_id: i64 = HOST_LISTENER_IMPLICIT,
    scope: const u8[:] = "",
    authority: const u8[:] = "",
}
const EMPTY_HOST_DECLARATIONS: HostDeclaration[0] = [];
const EMPTY_HOST_SCOPES: HostScope[0] = [];
const EMPTY_HOST_BINDINGS: HostBinding[0] = [];
const EMPTY_PREFIX_INDEX: i64[0] = [];
root struct Router<R> {
    entries: RouteEntry<R>[>..]&,
    segments: RouteSegment[>..]&,
    bytes: u8[>..]&,
    limits: RouteLimits = RouteLimits {
    },
    issue: RouteIssue = RouteIssue {
    },
    prefix_start: i64 = 0,
    prefix_bytes: i64 = 0,
    status_modules: i64 = 0,
    status_duration_stats: bool = false,
    prepared: bool = false,
    allow_connect: bool = false,
    policy: RoutePolicy = RoutePolicy {
    },
    current_response_policy: i64 = -1,
    current_execution: ExecutionClass = ExecutionClass.Inline,
    current_scope: i64 = 0,
    current_access_path_scope: i64 = 0,
    access_scope_overflow: bool = false,
    current_listener: i64 = HOST_LISTENER_IMPLICIT,
    host_scopes: HostScope[..HOST_SCOPES_MAX] = [],
    host_bindings: HostBinding[..HOST_BINDINGS_MAX] = [],
    listener_defaults: i64[HOST_LISTENERS_MAX] = [-1; HOST_LISTENERS_MAX],
    access_logs: AccessLogDeclaration[>..] = [],
    access_log_formats: AccessLogFormat[>..] = [],
    access_log_path_scopes: AccessLogPathScope[>..] = [],
    access_log_route_scopes: i64[>..] = [],
    prefix_actions: R[>..] = [],
    prefix_index: i64[>..] = [],
    access_log_path_selections: AccessLogSelection[>..] = [],
    response_policies: ResponsePolicyEntry[>..] = [],
    early_fields: HeaderField[>..] = [],
    rewrite_declarations: HeaderRewriteDeclaration[>..] = [],
    rewrite_commands: HeaderRewriteCommand[>..] = [],
    rewrite_selections: HeaderRewriteSelection[>..] = [],
    upstream_rewrite_declarations: HeaderRewriteDeclaration[>..] = [],
    upstream_rewrite_commands: HeaderRewriteCommand[>..] = [],
    upstream_rewrite_selections: HeaderRewriteSelection[>..] = [],
}
const ROUTE_COMPRESSION_ENABLED_BIT: i64 = 2305843009213693952;
const ROUTE_ALLOW_CONNECT_BIT: i64 = 4611686018427387904;
const ROUTE_STATUS_MODULES_MASK: i64 = 127;

struct RoutePlan<R> {
    server_timing_enabled: bool = false,
    status_modules: i64 = 0,
    status_duration_stats: bool = false,
    entries: const RouteEntry<R>[:],
    segments: const RouteSegment[:],
    bytes: const u8[:],
    limits: RouteLimits,
    issue: RouteIssue,
    response_policies: const ResponsePolicyEntry[:] = EMPTY_RESPONSE_POLICIES,
    early_fields: const HeaderField[:] = EMPTY_INFORMATIONAL_FIELDS,
    rewrite_commands: const HeaderRewriteCommand[:] = EMPTY_HEADER_REWRITE_COMMANDS,
    rewrite_selections: const HeaderRewriteSelection[:] = EMPTY_HEADER_REWRITE_SELECTIONS,
    upstream_rewrite_commands: const HeaderRewriteCommand[:] = EMPTY_HEADER_REWRITE_COMMANDS,
    upstream_rewrite_selections: const HeaderRewriteSelection[:] = EMPTY_HEADER_REWRITE_SELECTIONS,
    rewrite_path_scopes: const AccessLogPathScope[:] = EMPTY_ACCESS_LOG_PATH_SCOPES,
    rewrite_route_scopes: const i64[:] = EMPTY_ACCESS_LOG_ROUTE_SCOPES,
    prefix_actions: const R[:],
    prefix_index: const i64[:] = EMPTY_PREFIX_INDEX,
    access_log: AccessLogPlan = AccessLogPlan {
    },
    host_scopes: const HostScope[:] = EMPTY_HOST_SCOPES,
    host_bindings: const HostBinding[:] = EMPTY_HOST_BINDINGS,
    host_listeners: ListenerHostIndex[HOST_LISTENERS_MAX] = [ListenerHostIndex {
    }; HOST_LISTENERS_MAX],
}

struct HostScopeRegistry {
    scopes: const HostScope[:] = EMPTY_HOST_SCOPES,
    bytes: const u8[:] = "",
}
enum RouteMatchResult {
    Matched,
    NotFound,
    GeneratedOptions,
    MethodNotAllowed,
    InvalidMethod,
    InvalidPath,
    PathLimit,
    SegmentLimit,
    CaptureLimit,
    InvalidPlan,
}
struct RouteMatch {
    result: RouteMatchResult = RouteMatchResult.NotFound,
    route_id: i64 = -1,
    scope: i64 = 0,
    prefix_action_start: i64 = -1,
    prefix_action_count: i64 = 0,
    raw_suffix_start: i64 = -1,
}
fn valid_route_limits(limits: RouteLimits) -> bool {
    return limits.routes_max >= 0 && limits.path_bytes_max > 0 && limits.segments_max >= 0
        && limits.captures_max >= 0 && limits.storage_bytes_max >= 0
        && limits.compiled_segments_max >= 0 && limits.method_bytes_max > 0 && limits.response_policies_max >= 0
        && limits.header_rewrites_max >= 0 && limits.header_rewrite_commands_max >= 0
        && limits.header_rewrite_line_bytes_max >= 4
        && limits.host_scopes_max >= 0 && limits.host_scopes_max <= HOST_SCOPES_MAX
        && limits.host_bindings_max >= 0 && limits.host_bindings_max <= HOST_BINDINGS_MAX
        && limits.host_bytes_max > 0 && limits.access_logs_max >= 0
        && limits.prefix_actions_max >= 0 && limits.prefix_chain_actions_max >= 0
        && limits.access_logs_max <= ACCESS_LOG_SELECTION_MAX
        && limits.access_log_scopes_max >= 1 && limits.access_log_scopes_max <= ACCESS_LOG_PATH_SCOPES_MAX;
}

fn route_fail<R>(router: Router<R>&, error: RouteError, conflicting: i64 = -1) {
    if router.issue.error == RouteError.None {
        router.issue = RouteIssue {
            error: error,
            route_id: router.entries.len,
            conflicting_route_id: conflicting,
        };
    }
}
