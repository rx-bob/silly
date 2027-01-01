namespace silly;

enum HeaderRewrite {
    Add,
    Append,
    Merge,
    Set,
    SetIfEmpty,
    Unset,
    UnsetUnless,
    CookieUnset,
    CookieUnsetUnless,
    Expires,
    EnvSet,
    EnvUnset,
    ErrorDoc,
    Reproxy,
    AclRule,
    AclTrustedProxy,
    BasicAuth,
    DosDetector,
    ThrottleResponse,
}

enum HeaderRewritePolicy {
    Response,
    UpstreamRequest,
}

enum HeaderRewritePhase {
    Final,
    Early,
    All,
}

struct HeaderRewriteCommand {
    operation: HeaderRewrite,
    name_start: i64,
    name_bytes: i64,
    value_start: i64,
    value_bytes: i64,
}

struct HeaderRewriteDeclaration {
    command: HeaderRewriteCommand,
    phase: HeaderRewritePhase,
    scope: i64,
}

struct HeaderRewriteSpan {
    start: i64 = 0,
    count: i64 = 0,
}

struct HeaderRewriteSelection {
    final: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    early: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    env: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    error_doc: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    reproxy: bool = false,
    acl: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    acl_trusted: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    basic_auth: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    dos_detector: HeaderRewriteSpan = HeaderRewriteSpan {
    },
    throttle_response: bool = false,
}

const EMPTY_HEADER_REWRITE_COMMANDS: HeaderRewriteCommand[0] = [];
const EMPTY_HEADER_REWRITE_SELECTIONS: HeaderRewriteSelection[0] = [];

fn is_header_rewrite_passthrough_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.EnvSet || op == HeaderRewrite.EnvUnset || op == HeaderRewrite.ErrorDoc
        || op == HeaderRewrite.Reproxy || op == HeaderRewrite.AclRule || op == HeaderRewrite.AclTrustedProxy
        || op == HeaderRewrite.BasicAuth || op == HeaderRewrite.DosDetector
        || op == HeaderRewrite.ThrottleResponse;
}

struct HeaderRewriteProgram {
    commands: const HeaderRewriteCommand[:] = EMPTY_HEADER_REWRITE_COMMANDS,
    bytes: const u8[:] = "",
}

struct HeaderRewritePlanView {
    commands: const HeaderRewriteCommand[:] = EMPTY_HEADER_REWRITE_COMMANDS,
    selections: const HeaderRewriteSelection[:] = EMPTY_HEADER_REWRITE_SELECTIONS,
    bytes: const u8[:] = "",
}
