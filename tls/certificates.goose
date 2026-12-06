// Opt-in listener certificate collection for one TLS listener.
namespace silly_tls;

import silly from "..";
import.provider;

// One additional X.509 chain and its matching private key.
struct CredentialPair {
    chain: const u8[:] = "",
    key: const u8[:] = "",
}

enum CredentialFormat {
    X509,
    RawPublicKey
}

// One X.509 pair or one explicitly requested RFC 7250 signing key. Raw-key
// mode uses `raw_key`; the legacy `chain` and `key` fields keep their meaning.
struct Certificate {
    chain: const u8[:] = "",
    key: const u8[:] = "",
    format: CredentialFormat = CredentialFormat.X509,
    raw_key: const u8[:] = "",
    // At most one additional X.509 pair. Together with the primary pair this
    // lets one identity set carry one RSA and one ECDSA chain.
    alternate_pairs: const CredentialPair[:] = EMPTY_CREDENTIAL_PAIRS,
}

// One exact DNS name or alias bound to a certificate by its zero-based index in
// the collection. The name is an exact SNI name: no wildcard is interpreted, so
// certificate name coverage stays independent of application wildcard routing.
struct Binding {
    name: const u8[:] = "",
    certificate: i64 = 0,
}

// Optional TLS association from one listener/scope pair to an existing
// certificate collection member. Route declarations remain TLS-agnostic.
struct HostIdentity {
    listener_id: i64 = -1,
    scope: const u8[:] = "",
    certificate: i64 = 0,
}

const EMPTY_CERTIFICATES: Certificate[0] = [];
const EMPTY_BINDINGS: Binding[0] = [];
const EMPTY_HOST_IDENTITIES: HostIdentity[0] = [];
const EMPTY_CREDENTIAL_PAIRS: CredentialPair[0] = [];

// A listener certificate collection. Every credential is prepared under the
// listener's policy, so the configured TLS versions, ALPN and cipher, group and
// preference settings are the same for each certificate. `default` is the index
// of the certificate presented when a client sends no SNI or an unrecognized
// name; -1 configures no default, and such a handshake then fails.
struct Certificates {
    credentials: const Certificate[:] = EMPTY_CERTIFICATES,
    bindings: const Binding[:] = EMPTY_BINDINGS,
    default: i64 = -1,
}

// Startup diagnostic for a rejected collection, in the policy field vocabulary.
// `index` identifies the certificate whose credential failed, the binding whose
// name was refused, or the certificate a seal limit names; -1 when the failure
// is no single entry. `detail` is the earlier binding a duplicate name
// collides with, the failing member position (0, 1 or 2), or -1.
struct MapError {
    field: PolicyField = PolicyField.None,
    index: i64 = -1,
    detail: i64 = -1,
}

// Native mirror of MapError, as with the policy diagnostic.
struct NativeMapError {
    field: i64 = 0,
    index: i64 = -1,
    detail: i64 = -1,
}

// Native map entry points. A map owns one prepared context per certificate and
// the immutable name table a handshake reads; ownership is documented in
// server_tls.c alongside the implementation.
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

// Translate one native diagnostic, keeping the index the native stage named.
fn map_error(error: NativeMapError) -> MapError {
    return MapError {
        field: policy_field(error.field),
        index: error.index,
        detail: error.detail
    };
}

// Same translation for a refused binding: the native stage reports no binding
// position, so the collection position the caller is registering names it.
fn binding_error(error: NativeMapError, binding: i64) -> MapError {
    return MapError {
        field: policy_field(error.field),
        index: binding,
        detail: error.detail
    };
}

// Add every credential under `builder` and bind every exact SNI name before
// sealing. On failure the caller frees both `builder` and `map`.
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

// Publish one context handle for a listener certificate collection. The handle
// is an ordinary context: pass it as the listener's TLS context and release it
// with `free_context`, exactly like a single-certificate listener. Every
// credential is prepared with `policy`, and every name is validated and
// registered before publication, so a failure publishes nothing a listener can
// use and the caller can retry with corrected credentials. Diagnostics carry no
// filesystem paths or key material.
fn populate_host_bindings(map: i64, declarations: const silly::HostDeclaration[:],
    identities: const HostIdentity[:], listener_id: i64, credential_count: i64) -> MapError {
    var binding_count: i64 = 0;
    for index in declarations.len {
        let declaration = declarations[index];
        if declaration.listener_id != listener_id {
            continue;
        }
        binding_count += 1;
        var normalized: u8[255] = [0; 255];
        let parsed = silly::parse_host_binding(declaration.authority, normalized);
        if !parsed.valid || parsed.wildcard || parsed.ip_literal || parsed.port >= 0
            || parsed.key_len == 0 {
            return MapError {
                field: PolicyField.Name,
                index: index,
                detail: -1,
            };
        }
        var found = false;
        var credential: i64 = -1;
        for identity in identities {
            if identity.listener_id == listener_id && identity.scope == declaration.scope {
                found = true;
                credential = identity.certificate;
                break;
            }
        }
        if !found || credential < 0 || credential >= credential_count {
            return MapError {
                field: PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
        var error = NativeMapError {
        };
        if silly_tls_map_bind(map, credential, normalized[..parsed.key_len], error) == 0 {
            return binding_error(error, index);
        }
    }
    if binding_count == 0 {
        return MapError {
            field: PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    return MapError {
    };
}

// Shared allocation, policy setup, population and publication path for both
// legacy explicit maps and declaration-projected maps.
fn prepare_certificate_map(certificates: Certificates, policy: Policy,
    declarations: const silly::HostDeclaration[:], identities: const HostIdentity[:],
    listener_id: i64) -> Context, MapError {
    if certificates.credentials.len == 0
        || (listener_id < 0 && certificates.bindings.len == 0)
        || (listener_id >= 0 && certificates.bindings.len != 0)
        || certificates.default >= certificates.credentials.len {
        let blamed = if certificates.default >= certificates.credentials.len {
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
    let populated = if listener_id < 0 {
        populate_map(map, builder, certificates)
    } else {
        populate_map(map, builder, Certificates {
                credentials: certificates.credentials,
                bindings: EMPTY_BINDINGS,
                default: certificates.default,
            })
    };
    if populated.field != PolicyField.None {
        silly_tls_policy_free(builder);
        silly_tls_map_free(map);
        return Context {
        }, populated;
    }
    if listener_id >= 0 {
        let projected = populate_host_bindings(map, declarations, identities, listener_id,
            certificates.credentials.len);
        if projected.field != PolicyField.None {
            silly_tls_policy_free(builder);
            silly_tls_map_free(map);
            return Context {
            }, projected;
        }
    }
    var error = NativeMapError {
    };
    let published = silly_tls_map_seal(map, certificates.default, error);
    silly_tls_policy_free(builder);
    // Published context retains its map; release caller's map ref on every path.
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
    return prepare_certificate_map(certificates, policy, silly::EMPTY_HOST_DECLARATIONS,
        EMPTY_HOST_IDENTITIES, -1);
}

// Project exact route declarations for one TLS listener into the existing
// certificate-index map. The listener/scope association is supplied by the
// optional TLS package, independently of the shared core declarations.
fn prepare_host_certificates(certificates: Certificates,
    declarations: const silly::HostDeclaration[:], identities: const HostIdentity[:],
    listener_id: i64, policy: Policy) -> Context, MapError {
    if listener_id < 0 || listener_id >= silly::HOST_LISTENERS_MAX {
        return Context {
        }, MapError {
            field: PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    return prepare_certificate_map(certificates, policy, declarations, identities, listener_id);
}
