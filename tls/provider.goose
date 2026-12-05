// Optional server TLS provider. Contexts are immutable after preparation; sessions
// are owned by one I/O thread. The caller retains ownership of the descriptor.
// OpenSSL server defaults apply, with TLS 1.2 as the minimum protocol version.
namespace silly_tls;

extern fn silly_tls_context_create(chain: const u8[:], key: const u8[:]) -> i64;

extern fn silly_tls_context_free(context: i64);

extern fn silly_tls_session_create(context: i64, fd: i32) -> i64;

extern fn silly_tls_session_free(session: i64);

extern fn silly_tls_handshake(session: i64) -> i64;

extern fn silly_tls_read(session: i64, output: u8[:]) -> i64;

extern fn silly_tls_write(session: i64, input: const u8[:]) -> i64;

extern fn silly_tls_close(session: i64) -> i64;

extern fn silly_tls_pending(session: i64) -> i64;

extern fn silly_tls_alpn(session: i64) -> i64;

// A protocol version bound: the TLS 1.2 and TLS 1.3 version values plus
// `Inherit`, which keeps the provider default. One field carries both the value
// and whether the caller supplied it, so `VersionBound.Tls13` is unambiguously
// an explicit floor. The native boundary encodes these as 0, 1 and 2.
enum VersionBound {
    Inherit,
    Tls12,
    Tls13
}

// Startup policy fields. Version is the only field this release consumes; later
// fields keep their identifier stable so diagnostics do not change meaning.
// `Internal` (code 6) reports a provider initialization failure that no caller
// input can repair, such as an allocation failing before any policy check.
enum PolicyField {
    None,
    Credential,
    Version,
    Ciphers,
    Groups,
    Preference,
    Internal
}

// Startup diagnostic for a rejected policy. `field` names the policy dimension
// that failed. `index` is the zero-based position of a rejected list entry, or
// -1 when the failure is not an entry of a list.
struct PolicyError {
    field: PolicyField = PolicyField.None,
    index: i64 = -1
}

// Native mirror of PolicyError. The C boundary carries only integer codes; the
// enum mapping stays in Goose so the FFI layout is a plain pair of i64 values.
struct NativePolicyError {
    field: i64 = 0,
    index: i64 = -1
}

// A policy describes startup-only negotiation settings. An inherited bound
// keeps the provider default: a TLS 1.2 floor and the library's maximum version.
//
// Cipher list entries are colon-separated exact OpenSSL names: TLS 1.2 cipher
// names for `ciphers12` and standard TLS 1.3 suite names for `ciphers13`, for
// example "ECDHE-RSA-AES128-GCM-SHA256" and "TLS_AES_128_GCM_SHA256". A list is
// inherited when its `_supplied` flag is false; a supplied list must contain at
// least one entry, so a supplied empty string is an error. Selector keywords
// ("HIGH", "DEFAULT") are expanded rather than matched, so the native
// membership check rejects them with the index of the selector entry, and an
// expression prefix such as "!aNULL" is rejected by the syntax stage.
struct Policy {
    min_version: VersionBound = VersionBound.Inherit,
    max_version: VersionBound = VersionBound.Inherit,
    ciphers12: const u8[:] = "",
    ciphers12_supplied: bool = false,
    ciphers13: const u8[:] = "",
    ciphers13_supplied: bool = false
}

struct Context {
    handle: i64 = 0
}
struct Session {
    handle: i64 = 0
}
enum Status {
    Complete,
    WantRead,
    WantWrite,
    Closed,
    Fatal
}
enum Protocol {
    FallbackHttp1,
    NegotiatedHttp1
}
struct Result {
    status: Status,
    count: i64 = 0
}

extern fn silly_tls_policy_new() -> i64;

extern fn silly_tls_policy_free(policy: i64);

// Codes: 0 omitted, 1 TLS 1.2, 2 TLS 1.3.
extern fn silly_tls_policy_versions(policy: i64, minimum: i64, maximum: i64);

// Ordered, colon-separated exact names. A zero flag leaves that generation's
// provider defaults in place; a supplied list is copied by the builder.
extern fn silly_tls_policy_ciphers(policy: i64, list12: const u8[:], set12: i64,
    list13: const u8[:], set13: i64);

extern fn silly_tls_context_create_policy(policy: i64, chain: const u8[:], key: const u8[:],
    error: NativePolicyError&) -> i64;

// One mapping for both bounds: Inherit 0, TLS 1.2 1, TLS 1.3 2.
fn bound_code(bound: VersionBound) -> i64 {
    return if bound == VersionBound.Tls13 {
        2
    } else if bound == VersionBound.Tls12 {
        1
    } else {
        0
    };
}

fn policy_field(code: i64) -> PolicyField {
    return if code == 1 {
        PolicyField.Credential
    } else if code == 2 {
        PolicyField.Version
    } else if code == 3 {
        PolicyField.Ciphers
    } else if code == 4 {
        PolicyField.Groups
    } else if code == 5 {
        PolicyField.Preference
    } else if code == 6 {
        PolicyField.Internal
    } else {
        PolicyField.None
    };
}

fn bool_code(value: bool) -> i64 {
    return if value {
        1
    } else {
        0
    };
}

// Bytes an exact OpenSSL name never contains. The list separator is a colon, so
// commas and whitespace in an entry are separators from a different syntax.
fn cipher_separator(byte: u8) -> bool {
    return byte == ',' || byte == ' ' || byte == '\t' || byte == '\r' || byte == '\n';
}

// OpenSSL treats these leading bytes as list expressions, not names. A dash
// inside a name ("AES128-SHA") stays valid.
fn cipher_expression(byte: u8) -> bool {
    return byte == '-' || byte == '+' || byte == '!' || byte == '@' || byte == '=';
}

// The zero-based index of the first entry that cannot be an exact name, or -1.
// Empty entries, embedded NUL bytes, separators and expression prefixes are
// rejected before native string assembly.
fn invalid_cipher_entry(list: const u8[:]) -> i64 {
    var index: i64 = 0;
    var start: i64 = 0;
    var position: i64 = 0;
    while position < list.len {
        if list[position] == ':' {
            if position == start {
                return index;
            }
            if cipher_expression(list[start]) {
                return index;
            }
            index = index + 1;
            start = position + 1;
        } else if list[position] == 0 || cipher_separator(list[position]) {
            return index;
        }
        position = position + 1;
    }
    if start == list.len {
        return index;
    }
    return if cipher_expression(list[start]) {
        index
    } else {
        -1
    };
}

// A supplied list must be non-empty and every entry must be syntactically an
// exact name. Unknown names and provider-unsupported suites pass this check and
// fail the native membership check with the same entry index.
fn cipher_error(list: const u8[:], supplied: bool) -> PolicyError {
    if !supplied {
        return PolicyError {
        };
    }
    if list.len == 0 {
        return PolicyError {
            field: PolicyField.Ciphers,
            index: -1
        };
    }
    let invalid = invalid_cipher_entry(list);
    if invalid >= 0 {
        return PolicyError {
            field: PolicyField.Ciphers,
            index: invalid
        };
    }
    return PolicyError {
    };
}

// Prepare a context from a PEM certificate chain and its matching PEM private
// key under a startup policy. Publication returns a nonzero handle together with
// a neutral error (field None, index -1). A rejected policy returns a zero handle
// and names the field that failed; an inherited bound keeps the provider default,
// and version bounds or a supplied empty list are not list entries, so their
// index is -1. Internal initialization failures report `PolicyField.Internal`;
// no caller input can repair them, and no test can force them. Diagnostics never
// contain filesystem paths or key material, and the policy builder is released
// on every path.
fn prepare_with_policy(chain: const u8[:], key: const u8[:], policy: Policy) -> Context, PolicyError {
    let builder = silly_tls_policy_new();
    if builder == 0 {
        return Context {
        }, PolicyError {
            field: PolicyField.Internal,
            index: -1
        };
    }
    let cipher12 = cipher_error(policy.ciphers12, policy.ciphers12_supplied);
    if cipher12.field != PolicyField.None {
        silly_tls_policy_free(builder);
        return Context {
        }, cipher12;
    }
    let cipher13 = cipher_error(policy.ciphers13, policy.ciphers13_supplied);
    if cipher13.field != PolicyField.None {
        silly_tls_policy_free(builder);
        return Context {
        }, cipher13;
    }
    silly_tls_policy_versions(builder, bound_code(policy.min_version), bound_code(policy.max_version));
    silly_tls_policy_ciphers(builder, policy.ciphers12, bool_code(policy.ciphers12_supplied),
        policy.ciphers13, bool_code(policy.ciphers13_supplied));
    var native = NativePolicyError {
    };
    let handle = silly_tls_context_create_policy(builder, chain, key, native);
    silly_tls_policy_free(builder);
    return Context {
        handle: handle
    }, PolicyError {
        field: policy_field(native.field),
        index: native.index
    };
}

// A zero handle reports an invalid or unreadable certificate/key pair. No key
// material or filesystem paths are returned in this startup diagnostic. Both
// bounds are inherited, so the default policy preserves the TLS 1.2 floor and
// the provider maximum of the linked library.
fn prepare(chain: const u8[:], key: const u8[:]) -> Context {
    let context, error = prepare_with_policy(chain, key, Policy {
        });
    return context;
}

fn free_context(context: Context&) {
    silly_tls_context_free(context.handle);
    context.handle = 0;
}

fn create_session(context: Context, fd: i32) -> Session {
    return Session {
        handle: silly_tls_session_create(context.handle, fd)
    };
}

fn free_session(session: Session&) {
    silly_tls_session_free(session.handle);
    session.handle = 0;
}

fn result(value: i64) -> Result {
    return Result {
        status: if value > 0 {
            Status.Complete
        } else if value == -1 {
            Status.WantRead
        } else if value == -2 {
            Status.WantWrite
        } else if value == -3 {
            Status.Closed
        } else {
            Status.Fatal
        },
        count: if value > 0 {
            value
        } else {
            0
        }
    };
}

fn handshake(session: Session) -> Result {
    return result(silly_tls_handshake(session.handle));
}

fn read(session: Session, output: u8[:]) -> Result {
    return result(silly_tls_read(session.handle, output));
}

// Retry a suspended write with the same bytes and length.
fn write(session: Session, input: const u8[:]) -> Result {
    return result(silly_tls_write(session.handle, input));
}

fn close(session: Session) -> Result {
    return result(silly_tls_close(session.handle));
}

fn pending(session: Session) -> i64 {
    return silly_tls_pending(session.handle);
}

// Inspect only after a successful handshake.
fn protocol(session: Session) -> Protocol {
    return if silly_tls_alpn(session.handle) == 1 {
        Protocol.NegotiatedHttp1
    } else {
        Protocol.FallbackHttp1
    };
}

// Static dispatch table lets core invoke this provider without linking it directly.
extern fn silly_tls_dispatch() -> i64;

fn dispatch() -> i64 {
    return silly_tls_dispatch();
}
