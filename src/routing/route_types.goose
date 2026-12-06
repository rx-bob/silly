// Fixed metadata and borrowed startup/prepared routing owners.
namespace silly;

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
    host_scopes_max: i64 = 8,
    host_bindings_max: i64 = 16,
    host_bytes_max: i64 = 255,
}

// Inline capacity of the startup-owned host tables; RouteLimits bound their used counts below these.
const HOST_SCOPES_MAX = 32;
const HOST_BINDINGS_MAX = 128;
const HOST_LISTENERS_MAX = 4;
// The single buffered listener implicitly owns every binding registered without a listener.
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
    PolicyLimit,
    InvalidHost,
    DuplicateHost,
    UnknownHost,
    MultipleDefaults,
    InvalidListener,
    HostScopeLimit,
    HostBindingLimit,
}
struct RouteIssue {
    error: RouteError = RouteError.None,
    route_id: i64 = -1,
    conflicting_route_id: i64 = -1,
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
    action: R,
    options: RouteOptions,
    policy: RoutePolicy = RoutePolicy {
    },
    response_policy: i64 = -1,
    scope: i64 = 0,
    scope_next: i64 = -1,
}
// A named host scope owns one registration-order chain of global route IDs.
// Scope 0 is the unscoped group and always exists in a prepared plan.
struct HostScope {
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    first_route: i64 = -1,
    last_route: i64 = -1,
    route_count: i64 = 0,
}
enum HostPatternKind {
    Exact,
    Wildcard,
}
// A binding ties one normalized host pattern and optional port to a scope on one listener; keys borrow plan bytes.
struct HostBinding {
    listener_id: i64 = HOST_LISTENER_IMPLICIT,
    kind: HostPatternKind = HostPatternKind.Exact,
    key_start: i64 = 0,
    key_bytes: i64 = 0,
    label_count: i64 = 0,
    port: i64 = -1,
    scope: i64 = 0,
}
// Per-listener slice into sorted host_bindings and optional default scope (-1 when unset).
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
// Explicit listener context required to select a named host scope.
struct HostContext {
    listener_id: i64 = HOST_LISTENER_IMPLICIT,
    authority: const u8[:] = "",
    port: i64 = -1,
}
// Read-only startup declaration shared by route construction and optional TLS
// preparation. TLS credential selection is associated separately by listener
// and scope; this core record contains no TLS handles or credential paths.
struct HostDeclaration {
    listener_id: i64 = HOST_LISTENER_IMPLICIT,
    scope: const u8[:] = "",
    authority: const u8[:] = "",
}
const EMPTY_HOST_DECLARATIONS: HostDeclaration[0] = [];
const EMPTY_HOST_SCOPES: HostScope[0] = [];
const EMPTY_HOST_BINDINGS: HostBinding[0] = [];
struct Router<R> {
    entries: RouteEntry<R>[>..]&,
    segments: RouteSegment[>..]&,
    bytes: u8[>..]&,
    limits: RouteLimits = RouteLimits {
    },
    issue: RouteIssue = RouteIssue {
    },
    prefix_start: i64 = 0,
    prefix_bytes: i64 = 0,
    prepared: bool = false,
    policy: RoutePolicy = RoutePolicy {
    },
    current_response_policy: i64 = -1,
    current_execution: ExecutionClass = ExecutionClass.Inline,
    current_scope: i64 = 0,
    current_listener: i64 = HOST_LISTENER_IMPLICIT,
    host_scopes: HostScope[..HOST_SCOPES_MAX] = [],
    host_bindings: HostBinding[..HOST_BINDINGS_MAX] = [],
    listener_defaults: i64[HOST_LISTENERS_MAX] = [-1; HOST_LISTENERS_MAX],
    response_policies: ResponsePolicyEntry[>..] = [],
}
struct RoutePlan<R> {
    entries: const RouteEntry<R>[:],
    segments: const RouteSegment[:],
    bytes: const u8[:],
    limits: RouteLimits,
    issue: RouteIssue,
    response_policies: const ResponsePolicyEntry[:] = EMPTY_RESPONSE_POLICIES,
    host_scopes: const HostScope[:] = EMPTY_HOST_SCOPES,
    host_bindings: const HostBinding[:] = EMPTY_HOST_BINDINGS,
    host_listeners: ListenerHostIndex[HOST_LISTENERS_MAX] = [ListenerHostIndex {
        }; HOST_LISTENERS_MAX],
}
// Immutable view of the named scopes registered by a prepared router. The
// names borrow the prepared plan's startup-owned byte storage.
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
}
fn valid_route_limits(limits: RouteLimits) -> bool {
    return limits.routes_max >= 0 && limits.path_bytes_max > 0 && limits.segments_max >= 0
        && limits.captures_max >= 0 && limits.storage_bytes_max >= 0
        && limits.compiled_segments_max >= 0 && limits.method_bytes_max > 0 && limits.response_policies_max >= 0
        && limits.host_scopes_max >= 0 && limits.host_scopes_max <= HOST_SCOPES_MAX
        && limits.host_bindings_max >= 0 && limits.host_bindings_max <= HOST_BINDINGS_MAX
        && limits.host_bytes_max > 0;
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
