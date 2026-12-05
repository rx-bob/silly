namespace checks;

import cases from "../policy_cases";
import tls from "../../../tls";

// Startup-policy checks the TlsPolicy replay drives besides the capability
// tables: group-list recovery, the embedded-NUL case, the optional hybrid
// capability and the cipher preference dimension. They live here, next to the
// tables, so the replay file stays a driver. The ordering binding for the
// CipherHandshake machine lives in ../policy_order.

extern fn silly_tls_context_min_version(context: i64) -> i64;

extern fn silly_tls_context_max_version(context: i64) -> i64;

extern fn silly_tls_context_server_preference(context: i64) -> i64;

extern fn silly_tls_provider_server_preference() -> i64;

extern fn silly_tls_context_options_without_preference(context: i64) -> i64;

// The native policy builder, reached directly for a preference code the public
// enum cannot express. The fixture's `code:N` token takes the same path.
extern fn silly_tls_policy_new() -> i64;

extern fn silly_tls_policy_free(policy: i64);

extern fn silly_tls_policy_versions(policy: i64, minimum: i64, maximum: i64);

extern fn silly_tls_policy_ciphers(policy: i64, list12: const u8[:], set12: i64,
    list13: const u8[:], set13: i64);

extern fn silly_tls_policy_groups(policy: i64, groups: const u8[:], supplied: i64);

extern fn silly_tls_policy_preference(policy: i64, preference: i64);

extern fn silly_tls_context_create_policy(policy: i64, chain: const u8[:], key: const u8[:],
    error: silly_tls::NativePolicyError&) -> i64;

fn bool_code(value: bool) -> i64 {
    return if value {
        1
    } else {
        0
    };
}

// Production outcome for one supplied group list: whether a context published,
// and otherwise the diagnostic field code (4 for groups) and the index.
fn prepare_groups(directory: const u8[:], groups: const u8[:]) -> i64, i64, i64 {
    var policy = silly_tls::Policy {
    };
    policy.groups = groups;
    policy.groups_supplied = true;
    let context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), policy);
    if context.handle == 0 {
        let field = if error.field == silly_tls::PolicyField.Groups {
            4
        } else {
            0
        };
        return 0, field, error.index;
    }
    silly_tls::free_context(context);
    return 1, 0, -1;
}

// A rejected group list must not poison the next preparation in the same
// process: a narrower list publishes afterwards with the requested bounds.
fn assert_group_recovery(directory: const u8[:], provider_max: i64) {
    let refused, field, index = prepare_groups(directory, "X25519:NOT-A-GROUP");
    if refused != 0 || field != 4 || index != 1 {
        print("production mismatch group recovery refusal published ", refused, " field ", field,
            " index ", index);
        assert(false);
    }
    var policy = silly_tls::Policy {
    };
    policy.groups = "X25519";
    policy.groups_supplied = true;
    let context, second = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), policy);
    if context.handle == 0 {
        print("production mismatch group recovery did not publish after a rejected list");
        assert(false);
    }
    let minimum = silly_tls_context_min_version(context.handle);
    let maximum = silly_tls_context_max_version(context.handle);
    silly_tls::free_context(context);
    if minimum != 1 || maximum != provider_max {
        print("production mismatch group recovery bounds ", minimum, " ", maximum);
        assert(false);
    }
    print("recovered after a rejected group list with bounds ", minimum, "-", maximum);
}

// The hybrid group is an optional provider capability. The same case id states
// both outcomes, so a build whose library lacks the group replays the refusal
// instead of skipping the model.
fn hybrid_case(provider_max: i64, hybrid: bool) -> cases::Case {
    if hybrid {
        return cases::with_groups(cases::prepared(43, 0, 0, 1, provider_max), "X25519MLKEM768", 9);
    }
    return cases::with_groups(cases::refused_at(43, 0, 0, true, 4, 0), "X25519MLKEM768", 9);
}

// An embedded NUL cannot travel through a fixture argv string, so the public API
// is the only place the syntax stage can observe it: build the slice at runtime
// and require the first entry index.
fn assert_nul_rejected(directory: const u8[:]) {
    var list: u8[>..] = str("AES128");
    list.push(0);
    list.push('G');
    list.push('C');
    list.push('M');
    var policy = silly_tls::Policy {
    };
    policy.ciphers12 = list;
    policy.ciphers12_supplied = true;
    let context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), policy);
    if context.handle != 0 || error.field != silly_tls::PolicyField.Ciphers || error.index != 0 {
        print("production mismatch nul entry field ", error.index);
        assert(false);
    }
    print("embedded nul reported Ciphers at index 0");
}

// The public enum cannot name an invalid code, so the native builder is reached
// directly: bounds, lists and the raw preference code, then the create call,
// which is exactly the path the fixture's `code:N` token takes.
fn prepare_raw(directory: const u8[:], case: cases::Case) -> i64, i64, i64 {
    let builder = silly_tls_policy_new();
    if builder == 0 {
        return 0, 6, -1;
    }
    silly_tls_policy_versions(builder, case.min_code, case.max_code);
    silly_tls_policy_ciphers(builder, case.cipher12, bool_code(case.cipher12_supplied),
        case.cipher13, bool_code(case.cipher13_supplied));
    silly_tls_policy_groups(builder, case.groups, bool_code(case.groups_supplied));
    silly_tls_policy_preference(builder, case.preference);
    var native = silly_tls::NativePolicyError {
    };
    let handle = silly_tls_context_create_policy(builder, str(directory, "/server.pem"),
        str(directory, "/server.key"), native);
    silly_tls_policy_free(builder);
    if handle == 0 {
        return 0, native.field, native.index;
    }
    var published = silly_tls::Context {
        handle: handle
    };
    silly_tls::free_context(published);
    return 1, 0, -1;
}

// The option bit a published context must carry for this preference code: 2 sets
// it, 1 clears it and 0 keeps the provider's own value.
fn expected_preference_bit(code: i64, provider_bit: i64) -> i64 {
    if code == 2 {
        return 1;
    }
    if code == 1 {
        return 0;
    }
    return provider_bit;
}

// One prepared context's option word with the server-preference bit cleared, and
// that bit as the provider reports it. Comparing the masked words proves an
// explicit preference changes no other option.
fn prepared_options(directory: const u8[:], preference: silly_tls::Preference) -> i64, i64 {
    var policy = silly_tls::Policy {
    };
    policy.preference = preference;
    let context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), policy);
    if context.handle == 0 {
        return -1, -1;
    }
    let masked = silly_tls_context_options_without_preference(context.handle);
    let bit = silly_tls_context_server_preference(context.handle);
    silly_tls::free_context(context);
    return masked, bit;
}

// The three modes must differ only in the one provider option: an omitted or
// provider-default preference preserves the provider's own value, and the two
// explicit modes set or clear exactly that bit.
fn assert_preference_application(directory: const u8[:]) {
    let provider_bit = silly_tls_provider_server_preference();
    let default_word, default_bit = prepared_options(directory, silly_tls::Preference.ProviderDefault);
    let client_word, client_bit = prepared_options(directory, silly_tls::Preference.ClientOrder);
    let server_word, server_bit = prepared_options(directory, silly_tls::Preference.ServerOrder);
    if default_word < 0 || client_word < 0 || server_word < 0 {
        print("production mismatch preference preparation failed");
        assert(false);
    }
    if default_word != client_word || default_word != server_word {
        print("production mismatch preference changed options beyond its own bit");
        assert(false);
    }
    if default_bit != provider_bit {
        print("production mismatch provider default bit ", default_bit, " provider ", provider_bit);
        assert(false);
    }
    if client_bit != 0 || server_bit != 1 {
        print("production mismatch explicit preference bits client ", client_bit, " server ",
            server_bit);
        assert(false);
    }
    print("preference application: provider bit ", provider_bit, " client ", client_bit, " server ",
        server_bit);
}

// The provider's own preference bit, read from a fresh server context.
fn provider_preference_bit() -> i64 {
    return silly_tls_provider_server_preference();
}

// The numeric policy field code, so a mismatch message stays comparable with the
// case tables.
fn policy_field_code(field: silly_tls::PolicyField) -> i64 {
    if field == silly_tls::PolicyField.Credential {
        return 1;
    }
    if field == silly_tls::PolicyField.Version {
        return 2;
    }
    if field == silly_tls::PolicyField.Ciphers {
        return 3;
    }
    if field == silly_tls::PolicyField.Groups {
        return 4;
    }
    if field == silly_tls::PolicyField.Preference {
        return 5;
    }
    if field == silly_tls::PolicyField.Internal {
        return 6;
    }
    return 0;
}

// A rejected list in this process must not poison the next preparation: the same
// process prepares a fresh context successfully afterwards, and that context
// carries the requested bounds and suite rather than merely a handle.
fn assert_recovery(provider_max: i64, directory: const u8[:]) {
    var bad = silly_tls::Policy {
    };
    bad.ciphers12 = "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER";
    bad.ciphers12_supplied = true;
    let refused_context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), bad);
    if refused_context.handle != 0 || error.field != silly_tls::PolicyField.Ciphers
        || error.index != 1 {
        print("production mismatch recovery refusal field ", policy_field_code(error.field),
            " index ", error.index);
        assert(false);
    }
    var good = silly_tls::Policy {
    };
    good.ciphers12 = cases::TLS12_SUITE;
    good.ciphers12_supplied = true;
    let context, second = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), good);
    if context.handle == 0 {
        print("production mismatch recovery did not publish after a rejected list");
        assert(false);
    }
    let minimum = silly_tls_context_min_version(context.handle);
    let maximum = silly_tls_context_max_version(context.handle);
    let count = cases::applied_count(context.handle, 1);
    let shape = cases::applied_shape(context.handle, 1, true, cases::TLS12_SUITE);
    silly_tls::free_context(context);
    if minimum != 1 || maximum != provider_max {
        print("production mismatch recovery bounds ", minimum, " ", maximum);
        assert(false);
    }
    if count != 1 || shape != 2 {
        print("production mismatch recovery applied suites count ", count);
        assert(false);
    }
    print("recovered after a rejected suite list with bounds ", minimum, "-", maximum);
}

// The prepared context's preference bit, for the replay's per-case assertion.
fn context_preference_bit(context: i64) -> i64 {
    return silly_tls_context_server_preference(context);
}
