// Optional adapter that compiles the core router's host declaration table into
// the TLS package's ordinary explicit binding map.
namespace silly_tls_hosts;

import silly from "../..";
import tls from "..";

const TLS_HOST_BINDINGS_MAX = 16;

struct ProjectedHostName {
    name: u8[255] = [0; 255],
    name_bytes: i64 = 0,
    certificate: i64 = -1,
    declaration_index: i64 = -1,
}

fn host_identity_certificate(identities: const silly_tls::HostIdentity[:], listener_id: i64,
    scope: const u8[:]) -> i64 {
    for identity in identities {
        if identity.listener_id == listener_id && identity.scope == scope {
            return identity.certificate;
        }
    }
    return -1;
}

fn validate_host_identities(declarations: const silly::HostDeclaration[:],
    identities: const silly_tls::HostIdentity[:], listener_id: i64, credential_count: i64) -> silly_tls::MapError {
    // Validate every declaration, including HTTP-only scopes, against the
    // immutable inventory produced by the actual prepared route plan.
    // (The registry check is performed by the caller before this helper.)
    for index in identities.len {
        let identity = identities[index];
        if identity.listener_id != listener_id {
            continue;
        }
        if identity.certificate < 0 || identity.certificate >= credential_count {
            return silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
        var referenced = false;
        for declaration in declarations {
            if declaration.listener_id == listener_id && declaration.scope == identity.scope {
                referenced = true;
                break;
            }
        }
        if !referenced {
            return silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
        for previous in index {
            let earlier = identities[previous];
            if earlier.listener_id == listener_id && earlier.scope == identity.scope
                && earlier.certificate != identity.certificate {
                return silly_tls::MapError {
                    field: silly_tls::PolicyField.Duplicate,
                    index: index,
                    detail: previous,
                };
            }
        }
    }
    return silly_tls::MapError {
    };
}

fn eligible_sni_port(parsed_port: i64, local_port: i64) -> bool {
    if parsed_port < 0 {
        return true;
    }
    return local_port > 0 && parsed_port == local_port;
}

fn compile_host_bindings(declarations: const silly::HostDeclaration[:],
    identities: const silly_tls::HostIdentity[:], listener_id: i64, local_port: i64,
    credential_count: i64, name_storage: u8[:]) -> silly_tls::Binding[>..], i64[>..], silly_tls::MapError {
    let identities_valid = validate_host_identities(declarations, identities, listener_id,
        credential_count);
    if identities_valid.field != silly_tls::PolicyField.None {
        return [], [], identities_valid;
    }
    var published: ProjectedHostName[..TLS_HOST_BINDINGS_MAX] = [];
    var bindings: silly_tls::Binding[..TLS_HOST_BINDINGS_MAX] = [];
    var sources: i64[..TLS_HOST_BINDINGS_MAX] = [];
    for index in declarations.len {
        let declaration = declarations[index];
        if declaration.listener_id != listener_id {
            continue;
        }
        var normalized: u8[255] = [0; 255];
        let parsed = silly::parse_host_binding(declaration.authority, normalized);
        if !parsed.valid || parsed.key_len == 0 {
            return [], [], silly_tls::MapError {
                field: silly_tls::PolicyField.Name,
                index: index,
                detail: -1,
            };
        }
        if parsed.wildcard || parsed.ip_literal || !eligible_sni_port(parsed.port, local_port) {
            continue;
        }
        let credential = host_identity_certificate(identities, listener_id, declaration.scope);
        // A named scope without a TLS association remains an HTTP-only host.
        if credential < 0 {
            continue;
        }
        var duplicate: ProjectedHostName = ProjectedHostName {
        };
        var duplicate_found = false;
        for earlier in published {
            if earlier.name_bytes == parsed.key_len
                && earlier.name[..earlier.name_bytes] == normalized[..parsed.key_len] {
                duplicate = earlier;
                duplicate_found = true;
                break;
            }
        }
        if duplicate_found && duplicate.certificate != credential {
            return [], [], silly_tls::MapError {
                field: silly_tls::PolicyField.Duplicate,
                index: index,
                detail: duplicate.declaration_index,
            };
        }
        if duplicate_found {
            continue;
        }
        if published.len >= TLS_HOST_BINDINGS_MAX {
            return [], [], silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
        let name_start = published.len * 255;
        for byte_index in parsed.key_len {
            name_storage[name_start + byte_index] = normalized[byte_index];
        }
        bindings.push(silly_tls::Binding {
            name: name_storage[name_start..name_start + parsed.key_len],
            certificate: credential,
        });
        sources.push(index);
        published.push(ProjectedHostName {
            name: normalized,
            name_bytes: parsed.key_len,
            certificate: credential,
            declaration_index: index,
        });
    }
    if published.len == 0 {
        return [], [], silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    return bindings, sources, silly_tls::MapError {
    };
}

// Prepare route-declared SNI names for one listener. The returned TLS context
// is created through the normal TLS certificate loader, policy setup, seal and
// cleanup path. `local_port` is -1 while a port-0 listener has not been bound;
// port-specific declarations are ignored until its actual port is available.
fn prepare_host_certificates(certificates: silly_tls::Certificates,
    declarations: const silly::HostDeclaration[:], identities: const silly_tls::HostIdentity[:],
    registry: silly::HostScopeRegistry, listener_id: i64, local_port: i64,
    policy: silly_tls::Policy) -> silly_tls::Context, silly_tls::MapError {
    if listener_id < 0 || listener_id >= silly::HOST_LISTENERS_MAX {
        return silly_tls::Context {
        }, silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    if local_port < -1 || local_port > 65535 {
        return silly_tls::Context {
        }, silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    if certificates.bindings.len != 0 {
        return silly_tls::Context {
        }, silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: 0,
            detail: -1,
        };
    }
    for index in declarations.len {
        if !silly::host_scope_registered(registry, declarations[index].scope) {
            return silly_tls::Context {
            }, silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
    }
    for index in identities.len {
        if !silly::host_scope_registered(registry, identities[index].scope) {
            return silly_tls::Context {
            }, silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
    }
    var name_storage: u8[TLS_HOST_BINDINGS_MAX * 255] = [0; TLS_HOST_BINDINGS_MAX * 255];
    let bindings, sources, projection_error = compile_host_bindings(declarations, identities,
        listener_id, local_port, certificates.credentials.len, name_storage);
    if projection_error.field != silly_tls::PolicyField.None {
        return silly_tls::Context {
        }, projection_error;
    }
    let projected = silly_tls::Certificates {
        credentials: certificates.credentials,
        bindings: bindings,
        default: certificates.default,
    };
    let context, error = silly_tls::prepare_certificates(projected, policy);
    if error.field == silly_tls::PolicyField.Name || error.field == silly_tls::PolicyField.Duplicate {
        if error.index >= 0 && error.index < sources.len {
            return context, silly_tls::MapError {
                field: error.field,
                index: sources[error.index],
                detail: if error.detail >= 0 && error.detail < sources.len { sources[error.detail] } else { error.detail },
            };
        }
    }
    return context, error;
}
