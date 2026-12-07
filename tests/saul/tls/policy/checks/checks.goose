namespace checks;

import cases from "../cases";
import saul from "../../../../../../saul.goose";

import std;

import tls.tls;

extern fn silly_tls_context_min_version(context: i64) -> i64;

extern fn silly_tls_context_max_version(context: i64) -> i64;

extern fn silly_tls_context_server_preference(context: i64) -> i64;

extern fn silly_tls_provider_server_preference() -> i64;

extern fn silly_tls_context_options_without_preference(context: i64) -> i64;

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

fn hybrid_case(provider_max: i64, hybrid: bool) -> cases::Case {
    if hybrid {
        return cases::with_groups(cases::prepared(43, 0, 0, 1, provider_max), "X25519MLKEM768", 9);
    }
    return cases::with_groups(cases::refused_at(43, 0, 0, true, 4, 0), "X25519MLKEM768", 9);
}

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

fn expected_preference_bit(code: i64, provider_bit: i64) -> i64 {
    if code == 2 {
        return 1;
    }
    if code == 1 {
        return 0;
    }
    return provider_bit;
}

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

fn provider_preference_bit() -> i64 {
    return silly_tls_provider_server_preference();
}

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

fn context_preference_bit(context: i64) -> i64 {
    return silly_tls_context_server_preference(context);
}

fn assert_init_index_mismatch(bundle: i64, init: u8[:], observation: u8[:]) {
    let replay = saul::replay_start(bundle, "TlsPolicy");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, init, reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, observation, reply));
    if saul::reply_status(reply, true) != 3 || find(reply, "\"kind\":\"field_mismatch\"") < 0
        || find(reply, "\"field_path\":[\"error_index\"]") < 0
        || find(reply, "\"expected\":-1") < 0 || find(reply, "\"actual\":123") < 0 {
        print("unexpected synthetic observation verdict: ", reply);
        assert(false);
    }
    print("replay rejected synthetic index mismatch");
}
