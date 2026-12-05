// Replay the version-constrained startup policy against the real TLS provider.
// Each case runs production `prepare_with_policy` first, then replays the same
// decision against the Saul model and compares the snapshots. The model receives
// the provider maximum derived from the linked library. The capability tables
// live in ./policy_cases and state their expectations independently of the
// model, including the configured suite lists for both generations.

import cases from "./policy_cases";
import checks from "./policy_checks";
import order from "./policy_order";
import reference from "./policy_reference";
import saul from "../../../saul.goose";
import tls from "../../tls";

import os;
import std;

// Test-only read-only accessors from tls/native/test_accessors.c. Version codes:
// 1 TLS 1.2, 2 TLS 1.3.
extern fn silly_tls_context_min_version(context: i64) -> i64;

extern fn silly_tls_group_supported(name: const u8[:]) -> i64;

extern fn silly_tls_context_max_version(context: i64) -> i64;

extern fn silly_tls_provider_max_version() -> i64;

struct Snapshot {
    provider_max: i64,
    credentials_ok: bool,
    hybrid: bool = false,
    min_code: i64 = 0,
    max_code: i64 = 0,
    cipher12: i64 = 0,
    cipher13: i64 = 0,
    groups: i64 = 0,
    preference: i64 = 0,
    configured: bool = false,
    published: bool = false,
    field: i64 = 0,
    error_index: i64 = -1,
    resolved_min: i64 = 0,
    resolved_max: i64 = 0
}

fn code_name(code: i64) -> const u8[:] {
    if code == 2 {
        return "tls13";
    }
    if code == 1 {
        return "tls12";
    }
    return "omitted";
}

fn version_name(version: i64) -> const u8[:] {
    if version == 2 {
        return "1.3";
    }
    if version == 1 {
        return "1.2";
    }
    return "none";
}

fn boolean_text(value: bool) -> const u8[:] {
    if value {
        return "true";
    }
    return "false";
}

fn code_json(code: i64) -> u8[>..] {
    return str("{\"$args\":[],\"$variant\":\"", code_name(code), "\"}");
}

fn version_digits(version: i64) -> const u8[:] {
    if version == 2 {
        return "13";
    }
    return "12";
}

fn version_json(version: i64) -> u8[>..] {
    return str("{\"$args\":[],\"$variant\":\"v", version_digits(version), "\"}");
}

fn option_json(version: i64) -> u8[>..] {
    if version == 0 {
        return str("{\"$args\":[],\"$variant\":\"none\"}");
    }
    return str("{\"$args\":[", version_json(version), "],\"$variant\":\"some\"}");
}

fn state_json(snapshot: Snapshot&) -> u8[>..] {
    return str("{\"provider_max\":", version_json(snapshot.provider_max),
        ",\"credentials_ok\":", boolean_text(snapshot.credentials_ok),
        ",\"hybrid\":", boolean_text(snapshot.hybrid),
        ",\"min_code\":", code_json(snapshot.min_code),
        ",\"max_code\":", code_json(snapshot.max_code),
        ",\"cipher12\":", cases::list_json(snapshot.cipher12),
        ",\"cipher13\":", cases::list_json(snapshot.cipher13),
        ",\"groups\":", cases::group_list_json(snapshot.groups),
        ",\"preference\":", cases::preference_json(snapshot.preference),
        ",\"configured\":", boolean_text(snapshot.configured),
        ",\"published\":", boolean_text(snapshot.published),
        ",\"error_field\":", snapshot.field,
        ",\"error_index\":", snapshot.error_index,
        ",\"resolved_min\":", option_json(snapshot.resolved_min),
        ",\"resolved_max\":", option_json(snapshot.resolved_max),
        "}");
}

fn accepted_state(snapshot: Snapshot&) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":", state_json(snapshot), "}");
}

fn configure_json(min_code: i64, max_code: i64, shape12: i64, shape13: i64,
    shape_groups: i64, preference: i64) -> u8[>..] {
    return str("{\"name\":\"configure\",\"args\":[", code_json(min_code), ",",
        code_json(max_code), ",", cases::list_json(shape12), ",", cases::list_json(shape13), ",",
        cases::group_list_json(shape_groups), ",", cases::preference_json(preference), "]}");
}

// The policy enum for a case's preference code. A code outside 0-2 never reaches
// this mapping: the case's raw flag sends it to the native builder instead.
fn preference_value(code: i64) -> silly_tls::Preference {
    if code == 2 {
        return silly_tls::Preference.ServerOrder;
    }
    if code == 1 {
        return silly_tls::Preference.ClientOrder;
    }
    return silly_tls::Preference.ProviderDefault;
}

fn empty_action_json(name: const u8[:]) -> u8[>..] {
    return str("{\"name\":\"", name, "\",\"args\":[]}");
}

fn assert_matched(id: i64, label: const u8[:], reply: u8[>..]&) {
    if saul::reply_status(reply, true) != 0 {
        print("model mismatch case ", id, " ", label, ": ", reply);
        assert(false);
    }
}

fn replay_state(id: i64, replay: i64, label: const u8[:], json: const u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, json, reply));
    assert_matched(id, label, reply);
}

fn replay_action(id: i64, replay: i64, label: const u8[:], action: const u8[:], json: const u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, action, reply));
    if saul::reply_status(reply, false) != 0 {
        print("model mismatch case ", id, " ", label, " begin: ", reply);
        assert(false);
    }
    reply.clear();
    replay_state(id, replay, label, json);
}

fn field_code(field: silly_tls::PolicyField) -> i64 {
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

fn bound_value(code: i64) -> silly_tls::VersionBound {
    if code == 2 {
        return silly_tls::VersionBound.Tls13;
    }
    if code == 1 {
        return silly_tls::VersionBound.Tls12;
    }
    return silly_tls::VersionBound.Inherit;
}

fn request_policy(case: cases::Case) -> silly_tls::Policy {
    var policy = silly_tls::Policy {
    };
    policy.min_version = bound_value(case.min_code);
    policy.max_version = bound_value(case.max_code);
    policy.ciphers12 = case.cipher12;
    policy.ciphers12_supplied = case.cipher12_supplied;
    policy.ciphers13 = case.cipher13;
    policy.ciphers13_supplied = case.cipher13_supplied;
    policy.groups = case.groups;
    policy.groups_supplied = case.groups_supplied;
    policy.preference = preference_value(case.preference);
    return policy;
}

// The provider maximum comes from the linked library, not from a constant: the
// default policy resolves its ceiling, and the test-only probe cross-checks it.
fn provider_maximum(directory: const u8[:]) -> i64 {
    let context = silly_tls::prepare(str(directory, "/server.pem"), str(directory, "/server.key"));
    if context.handle == 0 {
        print("production mismatch default context did not publish under ", directory);
        assert(false);
    }
    let resolved = silly_tls_context_max_version(context.handle);
    silly_tls::free_context(context);
    let probe = silly_tls_provider_max_version();
    if resolved != probe {
        print("production mismatch provider maximum resolved ", resolved, " probe ", probe);
        assert(false);
    }
    if probe != 1 && probe != 2 {
        print("unsupported provider maximum ", probe);
        assert(false);
    }
    return probe;
}

// Model inputs and observed shapes: the cipher read-back, the table's group shape
// and the provider's hybrid-group capability, which is a provider fact the model
// treats as an input like the ceiling.
struct Shapes {
    cipher12: i64 = 0,
    cipher13: i64 = 0,
    groups: i64 = 0,
    hybrid: bool = false
}

// No ordered read-back of configured groups exists: on OpenSSL 3.6 there is no
// SSL_CTX getter, SSL_get1_groups is empty on a fresh SSL from a prepared context,
// and SSL_CTX_get0_implemented_groups lists implemented names. The group shape
// reaches the model from the table while production is held to publication, field
// and index; the handshake evidence is the ReferenceNegotiation offer replay.
fn check_production(directory: const u8[:], case: cases::Case) -> Shapes {
    if case.raw {
        let published, field, index = checks::prepare_raw(directory, case);
        if published != 0 || field != case.field || index != case.error_index {
            print("production mismatch case ", case.id, " raw preference published ", published,
                " field ", field, " index ", index);
            assert(false);
        }
        return Shapes {
            cipher12: case.cipher12_shape,
            cipher13: case.cipher13_shape,
            groups: case.groups_shape
        };
    }
    let key = if case.credentials_ok {
        str(directory, "/server.key")
    } else {
        str(directory, "/ca.key")
    };
    var context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"), key,
        request_policy(case));
    let published = context.handle != 0;
    if published != case.published {
        print("production mismatch case ", case.id, " publication expected ",
            boolean_text(case.published), " actual ", boolean_text(published));
        assert(false);
    }
    let field = field_code(error.field);
    if field != case.field {
        print("production mismatch case ", case.id, " field expected ", case.field, " actual ", field);
        assert(false);
    }
    if error.index != case.error_index {
        print("production mismatch case ", case.id, " index expected ", case.error_index,
            " actual ", error.index);
        assert(false);
    }
    if !published {
        return Shapes {
            cipher12: case.cipher12_shape,
            cipher13: case.cipher13_shape,
            groups: case.groups_shape
        };
    }
    var shapes = check_published(context.handle, case);
    silly_tls::free_context(context);
    return shapes;
}

// A published context must expose the bounds, suites and preference bit the case
// states, and the table's shape must agree with the suite read-back before the
// observed shape reaches the model.
fn check_published(context: i64, case: cases::Case) -> Shapes {
    let minimum = silly_tls_context_min_version(context);
    let maximum = silly_tls_context_max_version(context);
    let shape12 = cases::applied_shape(context, 1, case.cipher12_supplied, case.cipher12);
    let shape13 = cases::applied_shape(context, 2, case.cipher13_supplied, case.cipher13);
    let bit = checks::context_preference_bit(context);
    let expected_bit = checks::expected_preference_bit(case.preference,
        checks::provider_preference_bit());
    if bit != expected_bit {
        print("production mismatch case ", case.id, " preference bit expected ", expected_bit,
            " actual ", bit);
        assert(false);
    }
    if minimum != case.resolved_min {
        print("production mismatch case ", case.id, " resolved min expected ", case.resolved_min,
            " actual ", minimum);
        assert(false);
    }
    if maximum != case.resolved_max {
        print("production mismatch case ", case.id, " resolved max expected ", case.resolved_max,
            " actual ", maximum);
        assert(false);
    }
    if case.cipher12_supplied && shape12 != case.cipher12_shape {
        print("production mismatch case ", case.id, " cipher12 shape expected ",
            case.cipher12_shape, " actual ", shape12);
        assert(false);
    }
    if case.cipher13_supplied && shape13 != case.cipher13_shape {
        print("production mismatch case ", case.id, " cipher13 shape expected ",
            case.cipher13_shape, " actual ", shape13);
        assert(false);
    }
    return Shapes {
        cipher12: shape12,
        cipher13: shape13,
        groups: case.groups_shape
    };
}

// Snapshot after `configure` with the shape of each supplied list.
fn configured_state(provider_max: i64, case: cases::Case, shapes: Shapes&) -> Snapshot {
    return Snapshot {
        provider_max: provider_max,
        credentials_ok: case.credentials_ok,
        hybrid: shapes.hybrid,
        min_code: case.min_code,
        max_code: case.max_code,
        cipher12: shapes.cipher12,
        cipher13: shapes.cipher13,
        groups: shapes.groups,
        preference: case.preference,
        configured: true
    };
}

// Snapshot after `prepare` or any rejection: the case states the outcome.
fn outcome_state(provider_max: i64, case: cases::Case, shapes: Shapes&) -> Snapshot {
    return Snapshot {
        provider_max: provider_max,
        credentials_ok: case.credentials_ok,
        hybrid: shapes.hybrid,
        min_code: case.min_code,
        max_code: case.max_code,
        cipher12: shapes.cipher12,
        cipher13: shapes.cipher13,
        groups: shapes.groups,
        preference: case.preference,
        configured: true,
        published: case.published,
        field: case.field,
        error_index: case.error_index,
        resolved_min: case.resolved_min,
        resolved_max: case.resolved_max
    };
}

// Replay the single action the case expects after `configure`.
fn replay_outcome(id: i64, replay: i64, provider_max: i64, case: cases::Case, shapes: Shapes&) {
    var outcome = outcome_state(provider_max, case, shapes);
    let state = accepted_state(outcome);
    if case.published {
        replay_action(id, replay, "prepare", empty_action_json("prepare"), state);
        return;
    }
    if case.field == 2 {
        replay_action(id, replay, "reject_version", empty_action_json("reject_version"), state);
        return;
    }
    if case.field == 3 {
        replay_action(id, replay, "reject_ciphers", empty_action_json("reject_ciphers"), state);
        return;
    }
    if case.field == 4 {
        replay_action(id, replay, "reject_groups", empty_action_json("reject_groups"), state);
        return;
    }
    if case.field == 5 {
        replay_action(id, replay, "reject_preference", empty_action_json("reject_preference"), state);
        return;
    }
    replay_action(id, replay, "reject_credentials", empty_action_json("reject_credentials"), state);
}

fn replay_case(bundle: i64, case: cases::Case, provider_max: i64, shapes: Shapes&) {
    let replay = saul::replay_start(bundle, "TlsPolicy");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var reply: u8[>..] = [];
    let init = str("[", version_json(provider_max), ",", boolean_text(case.credentials_ok),
        ",", boolean_text(shapes.hybrid), "]");
    assert(saul::replay_begin_init(replay, init, reply));
    if saul::reply_status(reply, false) != 0 {
        print("model mismatch case ", case.id, " init: ", reply);
        assert(false);
    }
    reply.clear();
    var initial = Snapshot {
        provider_max: provider_max,
        credentials_ok: case.credentials_ok,
        hybrid: shapes.hybrid
    };
    assert(saul::replay_finish_init(replay, accepted_state(initial), reply));
    assert_matched(case.id, "init", reply);
    let arguments = configure_json(case.min_code, case.max_code, shapes.cipher12, shapes.cipher13,
        shapes.groups, case.preference);
    var configured = configured_state(provider_max, case, shapes);
    replay_action(case.id, replay, "configure", arguments, accepted_state(configured));
    replay_outcome(case.id, replay, provider_max, case, shapes);
}

fn run_case(bundle: i64, directory: const u8[:], provider_max: i64, hybrid: bool,
    case: cases::Case) {
    print("case ", case.id, " min=", code_name(case.min_code), " max=", code_name(case.max_code),
        " credentials=", boolean_text(case.credentials_ok), " published=",
        boolean_text(case.published), " field=", case.field, " groups=",
        boolean_text(case.groups_supplied), " preference=", case.preference, " provider=",
        version_name(provider_max));
    var shapes = check_production(directory, case);
    shapes.hybrid = hybrid;
    replay_case(bundle, case, provider_max, shapes);
}

// The hybrid group is an optional provider capability. The capability call is the
// model's input as well as the fixture probe's, so a build whose library lacks the
// group replays the refusal state instead of skipping the model.
fn assert_optional_group(bundle: i64, directory: const u8[:], provider_max: i64, hybrid: bool) {
    run_case(bundle, directory, provider_max, hybrid, checks::hybrid_case(provider_max, hybrid));
    if hybrid {
        print("hybrid group X25519MLKEM768 available and replayed");
    } else {
        print("hybrid group X25519MLKEM768 unavailable and replayed as Groups at index 0");
    }
}

fn::main() {
    let argv = args();
    assert(argv.len == 2);
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    assert(read_file("tests/saul/TlsPolicy.laws.saul", laws));
    assert(read_file("tests/saul/TlsPolicy.proof.saul", proof));
    var config = saul::Configuration {
        machine: "TlsPolicy",
        laws_name: "TlsPolicy.laws.saul",
        laws: laws,
        has_proof: true,
        proof_name: "TlsPolicy.proof.saul",
        proof: proof
    };
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print(reply);
        assert(false);
    }
    defer saul::bundle_free(bundle);
    let provider_max = provider_maximum(argv[1]);
    let hybrid = silly_tls_group_supported("X25519MLKEM768") == 1;
    print("provider max=", version_name(provider_max));
    print("group capability hybrid=", boolean_text(hybrid));
    cases::assert_pair_suites(provider_max);
    let cases = if provider_max == 2 {
        cases::cases_tls13()
    } else {
        cases::cases_tls12()
    };
    for case in cases {
        run_case(bundle, argv[1], provider_max, hybrid, case);
    }
    checks::assert_recovery(provider_max, argv[1]);
    checks::assert_nul_rejected(argv[1]);
    checks::assert_preference_application(argv[1]);
    checks::assert_group_recovery(argv[1], provider_max);
    order::assert_ordering(bundle, provider_max, argv[1]);
    reference::assert_reference_negotiation(bundle);
    assert_optional_group(bundle, argv[1], provider_max, hybrid);
    print("tls policy replay passed on provider ", version_name(provider_max), ": ", cases.len, " cases");
}
