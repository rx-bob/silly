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

fn populate_map(map: i64, builder: i64, certificates: Certificates) -> MapError {
    for index in certificates.credentials.len {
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

fn prepare_certificate_map(certificates: Certificates, policy: Policy) -> Context, MapError {
    if certificates.credentials.len == 0
        || certificates.bindings.len == 0
        || certificates.default < - 1
        || certificates.default >= certificates.credentials.len {
        let blamed = if certificates.default < - 1 || certificates.default >= certificates.credentials.len {
            certificates.default
        } else {
            -1
        };
        return Context {
        }, MapError {
            field: PolicyField.Limit,
            index: blamed,
            detail: -1,
        };
    }
    let map = silly_tls_map_new();
    let builder = silly_tls_policy_new();
    if map == 0 || builder == 0 {
        silly_tls_map_free(map);
        silly_tls_policy_free(builder);
        return Context {
        }, MapError {
            field: PolicyField.Internal,
            index: -1,
            detail: -1,
        };
    }
    let configured = configure_policy(builder, policy);
    if configured.field != PolicyField.None {
        silly_tls_policy_free(builder);
        silly_tls_map_free(map);
        return Context {
        }, MapError {
            field: configured.field,
            index: configured.index,
            detail: -1,
        };
    }
    let populated = populate_map(map, builder, certificates);
    if populated.field != PolicyField.None {
        silly_tls_policy_free(builder);
        silly_tls_map_free(map);
        return Context {
        }, populated;
    }
    var error = NativeMapError {
    };
    let published = silly_tls_map_seal(map, certificates.default, error);
    silly_tls_policy_free(builder);

    silly_tls_map_free(map);
    if published == 0 {
        return Context {
        }, map_error(error);
    }
    return Context {
        handle: published
    }, MapError {
        field: PolicyField.None,
        index: -1,
        detail: -1,
    };
}

fn prepare_certificates(certificates: Certificates, policy: Policy) -> Context, MapError {
    return prepare_certificate_map(certificates, policy);
}
