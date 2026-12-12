namespace silly_tls;

import ticket_rotation;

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

extern fn silly_tls_dispatch() -> i64;

extern fn silly_tls_dispatch_http2() -> i64;

enum VersionBound {
    Inherit,
    Tls12,
    Tls13
}

enum Preference {
    ProviderDefault,
    ClientOrder,
    ServerOrder
}

enum ClientAuth {
    Inherit,
    Disabled,
    Require {
        ca_file: const u8[:]
    }
}

enum PolicyField {
    None,
    Credential,
    Version,
    Ciphers,
    Groups,
    Preference,
    Internal,
    Name,
    Duplicate,
    Limit,
    Unsupported,
    ClientCa,
    Tickets
}

struct PolicyError {
    field: PolicyField = PolicyField.None,
    index: i64 = -1
}

struct NativePolicyError {
    field: i64 = 0,
    index: i64 = -1
}

enum Tickets {
    Off,
    Internal {
        lifetime_seconds: i64 = 3600
    }
}

struct Policy {
    min_version: VersionBound = VersionBound.Inherit,
    max_version: VersionBound = VersionBound.Inherit,
    ciphers12: const u8[:] = "",
    ciphers12_supplied: bool = false,
    ciphers13: const u8[:] = "",
    ciphers13_supplied: bool = false,
    groups: const u8[:] = "",
    groups_supplied: bool = false,
    preference: Preference = Preference.ProviderDefault,
    client_auth: ClientAuth = ClientAuth.Inherit,
    tickets: Tickets = Tickets.Internal {
    },
    max_tickets: i64 = 4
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
    NegotiatedHttp1,
    NegotiatedHttp2
}
struct Result {
    status: Status,
    count: i64 = 0
}

extern fn silly_tls_policy_new() -> i64;

extern fn silly_tls_policy_free(policy: i64);

extern fn silly_tls_policy_versions(policy: i64, minimum: i64, maximum: i64);

extern fn silly_tls_policy_ciphers(policy: i64, list12: const u8[:], set12: i64,
    list13: const u8[:], set13: i64);

extern fn silly_tls_policy_groups(policy: i64, groups: const u8[:], supplied: i64);

extern fn silly_tls_policy_preference(policy: i64, preference: i64);

extern fn silly_tls_policy_tickets(policy: i64, enabled: i64, lifetime: i64, maximum: i64);

extern fn silly_tls_policy_client_auth(policy: i64, mode: i64, ca_file: const u8[:]);

extern fn silly_tls_context_create_policy(policy: i64, chain: const u8[:], key: const u8[:],
    error: NativePolicyError&) -> i64;

extern fn silly_tls_context_create_rpk(policy: i64, key: const u8[:],
    error: NativePolicyError&) -> i64;

extern fn silly_tls_rpk_supported() -> i64;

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
    } else if code == 7 {
        PolicyField.Name
    } else if code == 8 {
        PolicyField.Duplicate
    } else if code == 9 {
        PolicyField.Limit
    } else if code == 10 {
        PolicyField.Unsupported
    } else if code == 11 {
        PolicyField.ClientCa
    } else if code == 12 {
        PolicyField.Tickets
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

fn preference_code(preference: Preference) -> i64 {
    return if preference == Preference.ServerOrder {
        2
    } else if preference == Preference.ClientOrder {
        1
    } else {
        0
    };
}

fn cipher_separator(byte: u8) -> bool {
    return byte == ',' || byte == ' ' || byte == '\t' || byte == '\r' || byte == '\n';
}

fn cipher_expression(byte: u8) -> bool {
    return byte == '-' || byte == '+' || byte == '!' || byte == '@' || byte == '=';
}

fn group_expression(byte: u8) -> bool {
    return cipher_expression(byte) || byte == '?' || byte == '*';
}

fn name_expression(byte: u8, groups: bool) -> bool {
    if groups {
        return group_expression(byte);
    }
    return cipher_expression(byte);
}

fn invalid_name_entry(list: const u8[:], groups: bool) -> i64 {
    var index: i64 = 0;
    var start: i64 = 0;
    var position: i64 = 0;
    while position < list.len {
        if list[position] == ':' {
            if position == start || name_expression(list[start], groups) {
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
    return if name_expression(list[start], groups) {
        index
    } else {
        -1
    };
}

fn invalid_cipher_entry(list: const u8[:]) -> i64 {
    return invalid_name_entry(list, false);
}

fn invalid_group_entry(list: const u8[:]) -> i64 {
    return invalid_name_entry(list, true);
}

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

fn group_error(list: const u8[:], supplied: bool) -> PolicyError {
    if !supplied {
        return PolicyError {
        };
    }
    if list.len == 0 {
        return PolicyError {
            field: PolicyField.Groups,
            index: -1
        };
    }
    let invalid = invalid_group_entry(list);
    if invalid >= 0 {
        return PolicyError {
            field: PolicyField.Groups,
            index: invalid
        };
    }
    return PolicyError {
    };
}

fn configure_policy(builder: i64, policy: Policy) -> PolicyError {
    let cipher12 = cipher_error(policy.ciphers12, policy.ciphers12_supplied);
    if cipher12.field != PolicyField.None {
        return cipher12;
    }
    let cipher13 = cipher_error(policy.ciphers13, policy.ciphers13_supplied);
    if cipher13.field != PolicyField.None {
        return cipher13;
    }
    let groups = group_error(policy.groups, policy.groups_supplied);
    if groups.field != PolicyField.None {
        return groups;
    }
    let auth = configure_client_auth(builder, policy.client_auth);
    if auth.field != PolicyField.None {
        return auth;
    }
    let tickets = configure_tickets(builder, policy.tickets, policy.max_tickets);
    if tickets.field != PolicyField.None {
        return tickets;
    }
    silly_tls_policy_versions(builder, bound_code(policy.min_version), bound_code(policy.max_version));
    silly_tls_policy_ciphers(builder, policy.ciphers12, bool_code(policy.ciphers12_supplied),
        policy.ciphers13, bool_code(policy.ciphers13_supplied));
    silly_tls_policy_groups(builder, policy.groups, bool_code(policy.groups_supplied));
    silly_tls_policy_preference(builder, preference_code(policy.preference));
    return PolicyError {
    };
}

fn configure_tickets(builder: i64, tickets: Tickets, maximum: i64) -> PolicyError {
    let lifetime = match tickets {
        Off => 3600,
        Internal internal => internal.lifetime_seconds,
    };
    if maximum < 0 || maximum > 16 || lifetime < 1 || lifetime > 604800 {
        return PolicyError {
            field: PolicyField.Tickets
        };
    }
    silly_tls_policy_tickets(builder, bool_code(tickets != Tickets.Off), lifetime, maximum);
    return PolicyError {
    };
}

fn configure_client_auth(builder: i64, auth: ClientAuth) -> PolicyError {
    return match auth {
        Inherit => {
            silly_tls_policy_client_auth(builder, 0, "");
            PolicyError {
            }
        },
        Disabled => {
            silly_tls_policy_client_auth(builder, 1, "");
            PolicyError {
            }
        },
        Require required => {
            let ca_file = required.ca_file;
            if ca_file.len == 0 {
                return PolicyError {
                    field: PolicyField.ClientCa,
                    index: -1
                };
            }
            var index: i64 = 0;
            while index < ca_file.len {
                if ca_file[index] == 0 {
                    return PolicyError {
                        field: PolicyField.ClientCa,
                        index: -1
                    };
                }
                index = index + 1;
            }
            silly_tls_policy_client_auth(builder, 2, ca_file);
            PolicyError {
            }
        }
    };
}

fn prepare_with_policy(chain: const u8[:], key: const u8[:], policy: Policy) -> Context, PolicyError {
    let builder = silly_tls_policy_new();
    if builder == 0 {
        return Context {
        }, PolicyError {
            field: PolicyField.Internal,
            index: -1
        };
    }
    let configured = configure_policy(builder, policy);
    if configured.field != PolicyField.None {
        silly_tls_policy_free(builder);
        return Context {
        }, configured;
    }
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
    silly_tls_rotation::renew_ticket_owner(context.handle);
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

fn write(session: Session, input: const u8[:]) -> Result {
    return result(silly_tls_write(session.handle, input));
}

fn close(session: Session) -> Result {
    return result(silly_tls_close(session.handle));
}

fn pending(session: Session) -> i64 {
    return silly_tls_pending(session.handle);
}

fn protocol(session: Session) -> Protocol {
    let selected = silly_tls_alpn(session.handle);
    return if selected == 2 {
        Protocol.NegotiatedHttp2
    } else if selected == 1 {
        Protocol.NegotiatedHttp1
    } else {
        Protocol.FallbackHttp1
    };
}

fn dispatch() -> i64 {
    return silly_tls_dispatch();
}

fn dispatch_http2() -> i64 {
    return silly_tls_dispatch_http2();
}

enum ClientVerify {
    Verify,
    Skip
}

struct ClientDispatch {
    provider: i64 = 0,
    context: i64 = 0
}

extern fn silly_tls_client_context_create(sni_host: const u8[:], ca_file: const u8[:], verify: i64) -> i64;

extern fn silly_tls_client_dispatch() -> i64;

fn create_client_dispatch(sni_host: const u8[:], ca_file: const u8[:],
    verify: ClientVerify = ClientVerify.Verify) -> ClientDispatch {
    let verify_flag = if verify == ClientVerify.Verify {
        1
    } else {
        0
    };
    let ctx = silly_tls_client_context_create(sni_host, ca_file, verify_flag);
    if ctx == 0 {
        return ClientDispatch {
        };
    }
    return ClientDispatch {
        provider: silly_tls_client_dispatch(),
        context: ctx
    };
}

extern fn silly_tls_linked_version(output: u8[:]) -> i64;

extern fn silly_tls_key_exchanges(output: u8[:]) -> i64;

extern fn silly_tls_key_exchanges_scope() -> i32;
