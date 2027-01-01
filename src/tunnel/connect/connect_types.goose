namespace silly;

const CONNECT_ATTEMPT_DELAY_DEFAULT_MS: i64 = 250;
const CONNECT_NAME_RESOLUTION_DELAY_DEFAULT_MS: i64 = 50;
const CONNECT_DELAY_MAX_MS: i64 = 60000;
const CONNECT_TIMEOUT_DEFAULT_MS: i64 = 30000;
const CONNECT_CANDIDATES_MAX: i64 = 16;
const CONNECT_RULES_MAX: i64 = 256;

enum ConnectFailureKind {
    None,
    InvalidAuthority,
    MethodNotAllowed,
    UnspecifiedAddress,
    AclDenied,
    DnsFailed,
    DnsTimeout,
    UpstreamConnectRefused,
    UpstreamConnectFailed,
    ConnectTimeout,
    CapacityExceeded,
    Cancelled,
}

struct ConnectOutcome {
    ok: bool = false,
    failure: ConnectFailureKind = ConnectFailureKind.None,
    system_error: i32 = 0,
}

enum ConnectAclAction {
    Allow,
    Deny,
}

enum ConnectAclFamily {
    Any,
    Ipv4,
    Ipv6,
}

struct ConnectAclRule {
    action: ConnectAclAction = ConnectAclAction.Deny,
    family: ConnectAclFamily = ConnectAclFamily.Any,
    address: u8[16] = [0; 16],
    prefix_len: u8 = 0,
    port_min: i32 = 0,
    port_max: i32 = 65535,
}

let EMPTY_CONNECT_ACL_RULES: ConnectAclRule[0] = [];

struct ConnectPolicy {
    rules: const ConnectAclRule[:] = EMPTY_CONNECT_ACL_RULES,
    name_resolution_delay_ms: i64 = CONNECT_NAME_RESOLUTION_DELAY_DEFAULT_MS,
    connection_attempt_delay_ms: i64 = CONNECT_ATTEMPT_DELAY_DEFAULT_MS,
    connect_timeout_ms: i64 = CONNECT_TIMEOUT_DEFAULT_MS,
    decline_non_connect: bool = false,
    resolver_max_threads: i64 = 0,
}

struct ConnectEyeballsConfig {
    name_resolution_delay_ms: i64 = CONNECT_NAME_RESOLUTION_DELAY_DEFAULT_MS,
    connection_attempt_delay_ms: i64 = CONNECT_ATTEMPT_DELAY_DEFAULT_MS,
    connect_timeout_ms: i64 = CONNECT_TIMEOUT_DEFAULT_MS,
}

fn connect_failure_http_status(kind: ConnectFailureKind) -> i32 {
    return match kind {
        None => 200,
        InvalidAuthority => 400,
        MethodNotAllowed => 405,
        UnspecifiedAddress => 403,
        AclDenied => 403,
        DnsFailed => 502,
        UpstreamConnectRefused => 502,
        UpstreamConnectFailed => 502,
        CapacityExceeded => 503,
        DnsTimeout => 504,
        ConnectTimeout => 504,
        Cancelled => 502,
    };
}

fn connect_outcome_http_status(outcome: ConnectOutcome) -> i32 {
    if outcome.ok {
        return 200;
    }
    return connect_failure_http_status(outcome.failure);
}
