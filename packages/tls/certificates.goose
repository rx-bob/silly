namespace silly_tls;

import.provider;

struct CredentialPair {
    chain: const u8[:] = "",
    key: const u8[:] = "",
}

enum CredentialFormat {
    X509,
    RawPublicKey
}

struct Certificate {
    chain: const u8[:] = "",
    key: const u8[:] = "",
    format: CredentialFormat = CredentialFormat.X509,
    raw_key: const u8[:] = "",

    alternate_pairs: const CredentialPair[:] = EMPTY_CREDENTIAL_PAIRS,
}

struct Binding {
    name: const u8[:] = "",
    certificate: i64 = 0,
}

struct HostIdentity {
    listener_id: i64 = -1,
    scope: const u8[:] = "",
    certificate: i64 = 0,
    client_auth: ClientAuth = ClientAuth.Inherit,
}

const EMPTY_CERTIFICATES: Certificate[0] = [];
const EMPTY_BINDINGS: Binding[0] = [];
const EMPTY_CREDENTIAL_PAIRS: CredentialPair[0] = [];

struct Certificates {
    credentials: const Certificate[:] = EMPTY_CERTIFICATES,
    bindings: const Binding[:] = EMPTY_BINDINGS,
    default: i64 = -1,
}

struct MapError {
    field: PolicyField = PolicyField.None,
    index: i64 = -1,
    detail: i64 = -1,
}

struct NativeMapError {
    field: i64 = 0,
    index: i64 = -1,
    detail: i64 = -1,
}

extern fn silly_tls_map_new() -> i64;

extern fn silly_tls_map_bind(map: i64, certificate: i64, name: const u8[:],
    error: NativeMapError&) -> i64;

extern fn silly_tls_map_add(map: i64, policy: i64, chain: const u8[:], key: const u8[:],
    error: NativeMapError&) -> i64;

extern fn silly_tls_map_add_member(map: i64, policy: i64, chain: const u8[:],
    key: const u8[:], error: NativeMapError&) -> i64;

extern fn silly_tls_map_add_alternate(map: i64, policy: i64, certificate: i64,
    chain: const u8[:], key: const u8[:], error: NativeMapError&) -> i64;

extern fn silly_tls_map_add_rpk(map: i64, policy: i64, key: const u8[:],
    error: NativeMapError&) -> i64;

extern fn silly_tls_map_seal(map: i64, default_certificate: i64, error: NativeMapError&) -> i64;

extern fn silly_tls_map_free(map: i64);

extern fn silly_tls_map_scope(map: i64, listener_id: i64, scope: const u8[:], builder: i64,
    error: NativeMapError&) -> i64;

extern fn silly_tls_map_set_fallback(map: i64, listener_id: i64, builder: i64,
    error: NativeMapError&) -> i64;

const EMPTY_CLIENT_AUTH: ClientAuth[0] = [];
const EMPTY_HOST_IDENTITIES: HostIdentity[0] = [];

struct MapClientAuth {
    slots: const ClientAuth[:] = EMPTY_CLIENT_AUTH,
    scopes: const HostIdentity[:] = EMPTY_HOST_IDENTITIES,
    listener_id: i64 = -1,
}

fn effective_client_auth(auth: ClientAuth, inherited: ClientAuth) -> ClientAuth {
    return match auth {
        Inherit => match inherited {
            Inherit => ClientAuth.Disabled,
            _ => inherited,
        },
        _ => auth,
    };
}

fn requires_client_auth(auth: ClientAuth) -> bool {
    return match auth {
        Require _ => true,
        _ => false,
    };
}

fn equal_client_auth(left: ClientAuth, right: ClientAuth) -> bool {
    return match left {
        Require lhs => match right {
            Require rhs => lhs.ca_file == rhs.ca_file,
            _ => false,
        },
        Disabled => match right {
            Disabled => true,
            _ => false,
        },
        Inherit => match right {
            Inherit => true,
            _ => false,
        },
    };
}

fn map_error(error: NativeMapError) -> MapError {
    return MapError {
        field: policy_field(error.field),
        index: error.index,
        detail: error.detail
    };
}

fn binding_error(error: NativeMapError, binding: i64) -> MapError {
    return MapError {
        field: policy_field(error.field),
        index: binding,
        detail: error.detail
    };
}

fn populate_map(map: i64, builder: i64, certificates: Certificates, auth: MapClientAuth) -> MapError {
    for index in certificates.credentials.len {
        if auth.slots.len != 0 {
            let configured = configure_client_auth(builder, auth.slots[index]);
            if configured.field != PolicyField.None {
                return MapError {
                    field: configured.field,
                    index: index
                };
            }
        }
        let credential = certificates.credentials[index];
        if credential.format == CredentialFormat.RawPublicKey {
            if credential.chain.len != 0 || credential.key.len != 0 || credential.raw_key.len == 0
                || credential.alternate_pairs.len != 0 {
                return MapError {
                    field: PolicyField.Credential,
                    index: index,
                    detail: -1
                };
            }
        } else if credential.raw_key.len != 0 {
            return MapError {
                field: PolicyField.Credential,
                index: index,
                detail: -1
            };
        }
        var error = NativeMapError {
        };
        let added = if credential.format == CredentialFormat.RawPublicKey {
            silly_tls_map_add_rpk(map, builder, credential.raw_key, error)
        } else if credential.alternate_pairs.len > 0 {
            silly_tls_map_add_member(map, builder, credential.chain, credential.key, error)
        } else {
            silly_tls_map_add(map, builder, credential.chain, credential.key, error)
        };
        if added == 0 {
            return map_error(error);
        }
        for member in credential.alternate_pairs.len {
            let pair = credential.alternate_pairs[member];
            if silly_tls_map_add_alternate(map, builder, index, pair.chain, pair.key, error) == 0 {
                return map_error(error);
            }
        }
    }
    for index in certificates.bindings.len {
        let binding = certificates.bindings[index];
        var error = NativeMapError {
        };
        if silly_tls_map_bind(map, binding.certificate, binding.name, error) == 0 {
            return binding_error(error, index);
        }
    }
    return MapError {
    };
}

fn register_map_auth(map: i64, builder: i64, auth: MapClientAuth) -> MapError {
    if auth.listener_id < 0 {
        return MapError {
        };
    }
    var registration = NativeMapError {
    };
    if silly_tls_map_set_fallback(map, auth.listener_id, builder, registration) == 0 {
        return map_error(registration);
    }
    for scope in auth.scopes {
        let configured = configure_client_auth(builder, scope.client_auth);
        if configured.field != PolicyField.None {
            return MapError {
                field: configured.field,
                index: configured.index,
            };
        }
        if silly_tls_map_scope(map, auth.listener_id, scope.scope, builder, registration) == 0 {
            return map_error(registration);
        }
    }
    return MapError {
    };
}

fn prepare_certificate_map(certificates: Certificates, policy: Policy, auth: MapClientAuth) -> Context, MapError {
    if certificates.credentials.len == 0
        || certificates.bindings.len == 0
        || certificates.default < - 1
        || certificates.default >= certificates.credentials.len
        || (auth.slots.len != 0 && auth.slots.len != certificates.credentials.len) {
        let blamed = if certificates.default < - 1 || certificates.default >= certificates.credentials.len {
            certificates.default
        } else {
            -1
        };
        return Context {
        }, MapError {
            field: PolicyField.Limit,
            index: blamed,
        };
    }
    let map = silly_tls_map_new();
    defer silly_tls_map_free(map);
    let builder = silly_tls_policy_new();
    defer silly_tls_policy_free(builder);
    if map == 0 || builder == 0 {
        return Context {
        }, MapError {
            field: PolicyField.Internal,
        };
    }
    let configured = configure_policy(builder, policy);
    if configured.field != PolicyField.None {
        return Context {
        }, MapError {
            field: configured.field,
            index: configured.index,
        };
    }
    let registered = register_map_auth(map, builder, auth);
    if registered.field != PolicyField.None {
        return Context {
        }, registered;
    }
    let populated = populate_map(map, builder, certificates, auth);
    if populated.field != PolicyField.None {
        return Context {
        }, populated;
    }
    var error = NativeMapError {
    };
    let published = silly_tls_map_seal(map, certificates.default, error);
    if published == 0 {
        return Context {
        }, map_error(error);
    }
    return Context {
        handle: published,
    }, MapError {
    };
}

fn prepare_certificates(certificates: Certificates, policy: Policy) -> Context, MapError {
    return prepare_certificate_map(certificates, policy, MapClientAuth {
        });
}

// Managed identity validation is a setup-only operation on private snapshots.
extern fn silly_tls_managed_identity(chain: const u8[:], key: const u8[:], name: const u8[:]) -> i64;

fn valid_managed_identity(chain: const u8[:], key: const u8[:], name: const u8[:]) -> bool {
    return silly_tls_managed_identity(chain, key, name) == 1;
}

extern fn silly_tls_managed_compare(previous: const u8[:], candidate: const u8[:]) -> i64;

extern fn silly_tls_managed_trust(file: const u8[:]) -> i64;
