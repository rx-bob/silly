namespace silly;

import src.server.proxy_protocol.types;

enum AclError {
    None,
    InvalidCidr,
    InvalidRule,
    InvalidAction,
    InvalidStatus,
    InvalidHeader,
    InvalidPath,
    InvalidMethod,
    InvalidLocation,
    TrieLimit,
    RuleLimit,
    PredicateLimit,
    StorageLimit,
}

struct Ipv4Cidr {
    network: u32 = 0,
    prefix_len: u8 = 0,
}

struct TrieAddrNode {
    child0: i32 = -1,
    child1: i32 = -1,
    terminal: bool = false,
}

const TRIE_ADDR_NODES_MAX: i64 = 16384;
const EMPTY_TRIE_ADDR_NODES: TrieAddrNode[0] = [];

struct CompiledTrieAddr {
    nodes: const TrieAddrNode[:] = EMPTY_TRIE_ADDR_NODES,
}

struct TrieAddr {
    entry_count: i64 = 0,
    nodes_max: i64 = TRIE_ADDR_NODES_MAX,
    nodes: TrieAddrNode[>..] = [],
}

enum AclAddrSource {
    Direct,
    Forwarded,
}

enum ClientIpSource {
    None,
    DirectPeer,
    ProxyProtocol,
    ForwardedHeader,
}

struct ResolvedClientIp {
    valid: bool = false,
    has_ipv4: bool = false,
    ipv4: u32 = 0,
    family: PeerFamily = PeerFamily.Unspecified,
    source: ClientIpSource = ClientIpSource.None,
    text: u8[..46] = [],
}

const ACL_XFF_HEADERS_MAX: i64 = 16;
const ACL_XFF_HOPS_MAX: i64 = 64;

const ACL_RULES_PER_SCOPE_MAX: i64 = 64;
const ACL_DECLS_MAX: i64 = 4096;
const ACL_COMPILED_RULES_MAX: i64 = 4096;
const ROUTE_ACL_ENABLED_BIT: i64 = 274877906944;
const ACL_PREDICATES_PER_RULE_MAX: i64 = 16;
const ACL_HEADERS_PER_RULE_MAX: i64 = 16;
const ACL_BODY_BYTES_MAX: i64 = 4096;
const ACL_LOCATION_BYTES_MAX: i64 = 4096;
const ACL_TRUSTED_PROXIES_MAX: i64 = 256;

enum AclAction {
    Allow,
    Deny,
    Redirect,
    Respond,
    Use,
    BasicAuth,
    DosDetector,
}

enum AclOutcome {
    FallThrough,
    Allow,
    Handled,
    Use,
}

enum AclResult {
    Continue,
    Handled,
    Use,
}

enum AclPredicateKind {
    Addr,
    Path,
    Method,
    Header,
}

enum AclStringMatch {
    Present,
    Exact,
    Prefix,
    Contains,
}

struct AclHeaderSpec {
    name: const u8[:] = "",
    value: const u8[:] = "",
}

const EMPTY_ACL_CIDRS: const u8[:][0] = [];
const EMPTY_ACL_HEADERS: AclHeaderSpec[0] = [];

struct AclPredicateSpec {
    kind: AclPredicateKind = AclPredicateKind.Path,
    match_mode: AclStringMatch = AclStringMatch.Exact,
    addr_source: AclAddrSource = AclAddrSource.Forwarded,
    negated: bool = false,
    ignore_case: bool = false,
    name: const u8[:] = "",
    value: const u8[:] = "",
    cidrs: const(const u8[:])[:] = EMPTY_ACL_CIDRS,
}

const EMPTY_ACL_PREDICATES: AclPredicateSpec[0] = [];

struct AclRuleSpec {
    action: AclAction = AclAction.Allow,
    status: i32 = 0,
    handler_id: i64 = 0,
    location: const u8[:] = "",
    body: const u8[:] = "",
    headers: const AclHeaderSpec[:] = EMPTY_ACL_HEADERS,
    predicates: const AclPredicateSpec[:] = EMPTY_ACL_PREDICATES,
}

struct AclSpan {
    offset: i64 = 0,
    len: i64 = 0,
}

struct AclHeaderEntry {
    name: AclSpan = AclSpan {
    },
    value: AclSpan = AclSpan {
    },
}

struct AclCompiledPredicate {
    kind: AclPredicateKind = AclPredicateKind.Path,
    match_mode: AclStringMatch = AclStringMatch.Exact,
    addr_source: AclAddrSource = AclAddrSource.Forwarded,
    negated: bool = false,
    ignore_case: bool = false,
    name: AclSpan = AclSpan {
    },
    value: AclSpan = AclSpan {
    },
    trie: AclSpan = AclSpan {
    },
}

struct AclCompiledRule {
    action: AclAction = AclAction.Allow,
    status: i32 = 0,
    handler_id: i64 = 0,
    location: AclSpan = AclSpan {
    },
    body: AclSpan = AclSpan {
    },
    headers: AclSpan = AclSpan {
    },
    predicates: AclSpan = AclSpan {
    },
}

const EMPTY_ACL_COMPILED_HEADERS: AclHeaderEntry[0] = [];
const EMPTY_ACL_COMPILED_PREDICATES: AclCompiledPredicate[0] = [];
const EMPTY_ACL_COMPILED_RULES: AclCompiledRule[0] = [];
const EMPTY_ACL_BYTES: u8[0] = [];

struct AclDecision {
    outcome: AclOutcome = AclOutcome.FallThrough,
    action: AclAction = AclAction.Allow,
    matched_rule: i64 = -1,
    status: i32 = 0,
    handler_id: i64 = 0,
    location: const u8[:] = "",
    body: const u8[:] = "",
    headers: const AclHeaderEntry[:] = EMPTY_ACL_COMPILED_HEADERS,
    bytes: const u8[:] = EMPTY_ACL_BYTES,
}
