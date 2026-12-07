namespace silly_tls_hosts;

import silly from "../../..";
import tls from "..";

const TLS_HOST_BINDINGS_MAX = 16;

struct ProjectedHostName {
    name: u8[255] = [0; 255],
    name_bytes: i64 = 0,
    certificate: i64 = -1,
    declaration_index: i64 = -1,
}

struct HostCertificateOptions {
    certificates: silly_tls::Certificates,
    declarations: const silly::HostDeclaration[:],
    identities: const silly_tls::HostIdentity[:],
    registry: silly::HostScopeRegistry,
    listener_id: i64,
    local_port: i64,
    policy: silly_tls::Policy,
}

struct HostBindingOptions {
    declarations: const silly::HostDeclaration[:],
    identities: const silly_tls::HostIdentity[:],
    listener_id: i64,
    local_port: i64,
    credential_count: i64,
}

struct HostBindingProjection {
    published: ProjectedHostName[..TLS_HOST_BINDINGS_MAX],
    bindings: silly_tls::Binding[..TLS_HOST_BINDINGS_MAX],
    sources: i64[..TLS_HOST_BINDINGS_MAX],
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

fn append_host_binding(projection: HostBindingProjection&, name_storage: u8[:],
    declaration: silly::HostDeclaration, index: i64, options: HostBindingOptions) -> silly_tls::MapError {
    var normalized: u8[255] = [0; 255];
    let parsed = silly::parse_host_binding(declaration.authority, normalized);
    if !parsed.valid || parsed.key_len == 0 {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Name,
            index: index,
            detail: -1,
        };
    }
    if parsed.wildcard || parsed.ip_literal || !eligible_sni_port(parsed.port, options.local_port) {
        return silly_tls::MapError {
        };
    }
    let credential = host_identity_certificate(options.identities, options.listener_id,
        declaration.scope);
    if credential < 0 {
        return silly_tls::MapError {
        };
    }
    var duplicate: ProjectedHostName = ProjectedHostName {
    };
    var duplicate_found = false;
    for earlier in projection.published {
        if earlier.name_bytes == parsed.key_len
            && earlier.name[..earlier.name_bytes] == normalized[..parsed.key_len] {
            duplicate = earlier;
            duplicate_found = true;
            break;
        }
    }
    if duplicate_found && duplicate.certificate != credential {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Duplicate,
            index: index,
            detail: duplicate.declaration_index,
        };
    }
    if duplicate_found {
        return silly_tls::MapError {
        };
    }
    if projection.published.len >= TLS_HOST_BINDINGS_MAX {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: index,
            detail: -1,
        };
    }
    let name_start = projection.published.len * 255;
    for byte_index in parsed.key_len {
        name_storage[name_start + byte_index] = normalized[byte_index];
    }
    projection.bindings.push(silly_tls::Binding {
            name: name_storage[name_start..name_start + parsed.key_len],
            certificate: credential,
        });
    projection.sources.push(index);
    projection.published.push(ProjectedHostName {
            name: normalized,
            name_bytes: parsed.key_len,
            certificate: credential,
            declaration_index: index,
        });
    return silly_tls::MapError {
    };
}

fn compile_host_bindings(
    options: HostBindingOptions,
    name_storage: u8[:]
) -> silly_tls::Binding[>..], i64[>..], silly_tls::MapError {
    let identities_valid = validate_host_identities(options.declarations, options.identities,
        options.listener_id, options.credential_count);
    if identities_valid.field != silly_tls::PolicyField.None {
        return [], [], identities_valid;
    }
    var projection = HostBindingProjection {
        published: [],
        bindings: [],
        sources: [],
    };
    for index in options.declarations.len {
        let declaration = options.declarations[index];
        if declaration.listener_id != options.listener_id {
            continue;
        }
        let error = append_host_binding(projection, name_storage, declaration, index, options);
        if error.field != silly_tls::PolicyField.None {
            return [], [], error;
        }
    }
    if projection.published.len == 0 {
        return [], [], silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    return projection.bindings, projection.sources, silly_tls::MapError {
    };
}

fn validate_host_certificate_options(options: HostCertificateOptions) -> silly_tls::MapError {
    if options.listener_id < 0 || options.listener_id >= silly::HOST_LISTENERS_MAX {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    if options.local_port < - 1 || options.local_port > 65535 {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: -1,
            detail: -1,
        };
    }
    if options.certificates.bindings.len != 0 {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: 0,
            detail: -1,
        };
    }
    for index in options.declarations.len {
        if !silly::host_scope_registered(options.registry, options.declarations[index].scope) {
            return silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
    }
    for index in options.identities.len {
        if !silly::host_scope_registered(options.registry, options.identities[index].scope) {
            return silly_tls::MapError {
                field: silly_tls::PolicyField.Limit,
                index: index,
                detail: -1,
            };
        }
    }
    return silly_tls::MapError {
    };
}

const TLS_HOST_CREDENTIALS_MAX = 8;
const TLS_HOST_SCOPES_MAX = 32;

struct HostAuthProjection {
    credentials: silly_tls::Certificate[..TLS_HOST_CREDENTIALS_MAX],
    policies: silly_tls::ClientAuth[..TLS_HOST_CREDENTIALS_MAX],
    identities: silly_tls::HostIdentity[..TLS_HOST_SCOPES_MAX],
    originals: i64[..TLS_HOST_CREDENTIALS_MAX],
    sources: i64[..TLS_HOST_SCOPES_MAX],
    default_slot: i64 = -1,
    assigned: bool[TLS_HOST_CREDENTIALS_MAX] = [false; TLS_HOST_CREDENTIALS_MAX],
}

fn scope_has_sni_binding(options: HostCertificateOptions, scope: const u8[:]) -> bool {
    for declaration in options.declarations {
        if declaration.listener_id != options.listener_id || declaration.scope != scope {
            continue;
        }
        var normalized: u8[255] = [0; 255];
        let parsed = silly::parse_host_binding(declaration.authority, normalized);
        if parsed.valid && !parsed.wildcard && !parsed.ip_literal
            && eligible_sni_port(parsed.port, options.local_port) {
            return true;
        }
    }
    return false;
}

fn repeated_identity(projection: HostAuthProjection&, identity: silly_tls::HostIdentity,
    effective: silly_tls::ClientAuth, index: i64) -> bool, silly_tls::MapError {
    for previous in projection.identities.len {
        let earlier = projection.identities[previous];
        let same_credential = projection.originals[earlier.certificate] == identity.certificate;
        let same_policy = silly_tls::equal_client_auth(earlier.client_auth, effective);
        let ambiguous_default = identity.certificate == projection.default_slot
            && same_credential && !same_policy;
        let conflicting_scope = earlier.scope == identity.scope && (!same_credential || !same_policy);
        if ambiguous_default || conflicting_scope {
            return false, silly_tls::MapError {
                field: silly_tls::PolicyField.Duplicate,
                index: index,
                detail: projection.sources[previous],
            };
        }
        if earlier.scope == identity.scope {
            return true, silly_tls::MapError {
            };
        }
    }
    return false, silly_tls::MapError {
    };
}

fn project_auth_slot(options: HostCertificateOptions, projection: HostAuthProjection&,
    identity: silly_tls::HostIdentity, effective: silly_tls::ClientAuth, index: i64) -> i64, silly_tls::MapError {
    let original = identity.certificate;
    if !scope_has_sni_binding(options, identity.scope) {
        if original == projection.default_slot {
            projection.policies[original] = effective;
        }
        return original, silly_tls::MapError {
        };
    }
    if !projection.assigned[original] {
        projection.assigned[original] = true;
        projection.policies[original] = effective;
        return original, silly_tls::MapError {
        };
    }
    for candidate in projection.policies.len {
        if projection.assigned[candidate] && projection.originals[candidate] == original
            && silly_tls::equal_client_auth(projection.policies[candidate], effective) {
            return candidate, silly_tls::MapError {
            };
        }
    }
    if projection.credentials.len >= TLS_HOST_CREDENTIALS_MAX {
        return -1, silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: index,
        };
    }
    let slot = projection.credentials.len;
    projection.assigned[slot] = true;
    projection.credentials.push(options.certificates.credentials[original]);
    projection.policies.push(effective);
    projection.originals.push(original);
    return slot, silly_tls::MapError {
    };
}

fn append_auth_identity(options: HostCertificateOptions, projection: HostAuthProjection&,
    inherited: silly_tls::ClientAuth, index: i64) -> silly_tls::MapError {
    let identity = options.identities[index];
    if identity.listener_id != options.listener_id {
        return silly_tls::MapError {
        };
    }
    let effective = silly_tls::effective_client_auth(identity.client_auth, inherited);
    let duplicate, conflict = repeated_identity(projection, identity, effective, index);
    if duplicate || conflict.field != silly_tls::PolicyField.None {
        return conflict;
    }
    if projection.identities.len >= TLS_HOST_SCOPES_MAX {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: index,
        };
    }
    let slot, error = project_auth_slot(options, projection, identity, effective, index);
    if error.field != silly_tls::PolicyField.None {
        return error;
    }
    projection.identities.push(silly_tls::HostIdentity {
            listener_id: options.listener_id,
            scope: identity.scope,
            certificate: slot,
            client_auth: effective,
        });
    projection.sources.push(index);
    return silly_tls::MapError {
    };
}

fn project_host_auth(options: HostCertificateOptions, projection: HostAuthProjection&) -> silly_tls::MapError {
    let count = options.certificates.credentials.len;
    if count == 0 || count > TLS_HOST_CREDENTIALS_MAX
        || options.certificates.default < - 1 || options.certificates.default >= count {
        return silly_tls::MapError {
            field: silly_tls::PolicyField.Limit,
            index: options.certificates.default,
        };
    }
    let checked = validate_host_identities(options.declarations, options.identities, options.listener_id, count);
    if checked.field != silly_tls::PolicyField.None {
        return checked;
    }
    let inherited = silly_tls::effective_client_auth(options.policy.client_auth, silly_tls::ClientAuth.Disabled);
    for original in count {
        projection.credentials.push(options.certificates.credentials[original]);
        projection.policies.push(inherited);
        projection.originals.push(original);
    }
    projection.default_slot = options.certificates.default;
    for index in options.identities.len {
        let error = append_auth_identity(options, projection, inherited, index);
        if error.field != silly_tls::PolicyField.None {
            return error;
        }
    }
    return silly_tls::MapError {
    };
}

fn prepare_host_certificates(
    options: HostCertificateOptions,
) -> silly_tls::Context, silly_tls::MapError {
    let validation_error = validate_host_certificate_options(options);
    if validation_error.field != silly_tls::PolicyField.None {
        return silly_tls::Context {
        }, validation_error;
    }
    var projection = HostAuthProjection {
        credentials: [],
        policies: [],
        identities: [],
        originals: [],
        sources: [],
    };
    let auth_error = project_host_auth(options, projection);
    if auth_error.field != silly_tls::PolicyField.None {
        return silly_tls::Context {
        }, auth_error;
    }
    var name_storage: u8[TLS_HOST_BINDINGS_MAX * 255] = [0; TLS_HOST_BINDINGS_MAX * 255];
    let binding_options = HostBindingOptions {
        declarations: options.declarations,
        identities: projection.identities,
        listener_id: options.listener_id,
        local_port: options.local_port,
        credential_count: projection.credentials.len,
    };
    let bindings, sources, projection_error = compile_host_bindings(binding_options, name_storage);
    if projection_error.field != silly_tls::PolicyField.None {
        return silly_tls::Context {
        }, projection_error;
    }
    let projected = silly_tls::Certificates {
        credentials: projection.credentials,
        bindings: bindings,
        default: projection.default_slot,
    };
    var needs_guard = silly_tls::requires_client_auth(options.policy.client_auth);
    for identity in projection.identities {
        if silly_tls::requires_client_auth(identity.client_auth) {
            needs_guard = true;
        }
    }
    let auth = if needs_guard {
        silly_tls::MapClientAuth {
            slots: projection.policies,
            scopes: projection.identities,
            listener_id: options.listener_id,
        }
    } else {
        silly_tls::MapClientAuth {
        }
    };
    let context, error = silly_tls::prepare_certificate_map(projected, options.policy, auth);
    if error.field == silly_tls::PolicyField.Name || error.field == silly_tls::PolicyField.Duplicate {
        if error.index >= 0 && error.index < sources.len {
            return context, silly_tls::MapError {
                field: error.field,
                index: sources[error.index],
                detail: if error.detail >= 0 && error.detail < sources.len {
                    sources[error.detail]
                } else {
                    error.detail
                },
            };
        }
    }
    return context, error;
}
