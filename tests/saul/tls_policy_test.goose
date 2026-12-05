// Replay the version-constrained startup policy against the real TLS provider.
// Each case runs production `prepare_with_policy` first, then replays the same
// decision against the Saul model and compares the snapshots. The model receives
// the provider maximum derived from the linked library, and each capability
// table states its expectations independently of the model.

import saul from "../../../saul.goose";
import tls from "../../tls";

import os;
import std;

// Test-only read-only accessors from tls/native/test_accessors.c. Version codes:
// 1 TLS 1.2, 2 TLS 1.3.
extern fn silly_tls_context_min_version(context: i64) -> i64;

extern fn silly_tls_context_max_version(context: i64) -> i64;

extern fn silly_tls_provider_max_version() -> i64;

struct Case {
    id: i64,
    min_code: i64,
    max_code: i64,
    credentials_ok: bool,
    published: bool,
    field: i64,
    error_index: i64 = -1,
    resolved_min: i64 = 0,
    resolved_max: i64 = 0
}

struct Snapshot {
    provider_max: i64,
    credentials_ok: bool,
    min_code: i64 = 0,
    max_code: i64 = 0,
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
        ",\"min_code\":", code_json(snapshot.min_code),
        ",\"max_code\":", code_json(snapshot.max_code),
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

fn configure_json(min_code: i64, max_code: i64) -> u8[>..] {
    return str("{\"name\":\"configure\",\"args\":[", code_json(min_code), ",",
        code_json(max_code), "]}");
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

fn request_policy(min_code: i64, max_code: i64) -> silly_tls::Policy {
    var policy = silly_tls::Policy {
    };
    policy.min_version = bound_value(min_code);
    policy.max_version = bound_value(max_code);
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

fn check_production(directory: const u8[:], case: Case) {
    let key = if case.credentials_ok {
        str(directory, "/server.key")
    } else {
        str(directory, "/ca.key")
    };
    let context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"), key,
        request_policy(case.min_code, case.max_code));
    let published = context.handle != 0;
    let minimum = if published {
        silly_tls_context_min_version(context.handle)
    } else {
        0
    };
    let maximum = if published {
        silly_tls_context_max_version(context.handle)
    } else {
        0
    };
    if published {
        silly_tls::free_context(context);
    }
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
        return;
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
}

fn replay_case(bundle: i64, case: Case, provider_max: i64) {
    let replay = saul::replay_start(bundle, "TlsPolicy");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var reply: u8[>..] = [];
    let init = str("[", version_json(provider_max), ",", boolean_text(case.credentials_ok), "]");
    assert(saul::replay_begin_init(replay, init, reply));
    if saul::reply_status(reply, false) != 0 {
        print("model mismatch case ", case.id, " init: ", reply);
        assert(false);
    }
    reply.clear();
    var initial = Snapshot {
        provider_max: provider_max,
        credentials_ok: case.credentials_ok
    };
    assert(saul::replay_finish_init(replay, accepted_state(initial), reply));
    assert_matched(case.id, "init", reply);
    var configured = Snapshot {
        provider_max: provider_max,
        credentials_ok: case.credentials_ok,
        min_code: case.min_code,
        max_code: case.max_code,
        configured: true
    };
    replay_action(case.id, replay, "configure", configure_json(case.min_code, case.max_code),
        accepted_state(configured));
    if case.published {
        var prepared = Snapshot {
            provider_max: provider_max,
            credentials_ok: case.credentials_ok,
            min_code: case.min_code,
            max_code: case.max_code,
            configured: true,
            published: true,
            resolved_min: case.resolved_min,
            resolved_max: case.resolved_max
        };
        replay_action(case.id, replay, "prepare", empty_action_json("prepare"),
            accepted_state(prepared));
        return;
    }
    var rejected = Snapshot {
        provider_max: provider_max,
        credentials_ok: case.credentials_ok,
        min_code: case.min_code,
        max_code: case.max_code,
        configured: true,
        field: case.field,
        error_index: case.error_index
    };
    if case.field == 2 {
        replay_action(case.id, replay, "reject_version", empty_action_json("reject_version"),
            accepted_state(rejected));
        return;
    }
    replay_action(case.id, replay, "reject_credentials", empty_action_json("reject_credentials"),
        accepted_state(rejected));
}

fn run_case(bundle: i64, directory: const u8[:], provider_max: i64, case: Case) {
    print("case ", case.id, " min=", code_name(case.min_code), " max=", code_name(case.max_code),
        " credentials=", boolean_text(case.credentials_ok), " published=",
        boolean_text(case.published), " field=", case.field, " provider=", version_name(provider_max));
    check_production(directory, case);
    replay_case(bundle, case, provider_max);
}

// A published case: both bounds resolve to the supplied codes.
fn prepared(id: i64, minimum: i64, maximum: i64, low: i64, high: i64) -> Case {
    return Case {
        id: id,
        min_code: minimum,
        max_code: maximum,
        credentials_ok: true,
        published: true,
        field: 0,
        resolved_min: low,
        resolved_max: high
    };
}

// A refused case: no context is published, so no bounds resolve.
fn refused(id: i64, minimum: i64, maximum: i64, credentials_ok: bool, field: i64) -> Case {
    return Case {
        id: id,
        min_code: minimum,
        max_code: maximum,
        credentials_ok: credentials_ok,
        published: false,
        field: field
    };
}

// Hand-written expectations for a provider whose maximum is TLS 1.3.
fn cases_tls13() -> Case[9] {
    return [
        prepared(0, 0, 0, 1, 2),
        prepared(1, 0, 1, 1, 1),
        prepared(2, 1, 0, 1, 2),
        prepared(3, 1, 1, 1, 1),
        prepared(4, 2, 2, 2, 2),
        prepared(5, 0, 2, 1, 2),
        refused(6, 2, 1, true, 2),
        refused(7, 0, 0, false, 1),
        refused(8, 2, 1, false, 2)
    ];
}

// Hand-written expectations for a provider whose maximum is TLS 1.2: every
// TLS 1.3 request is an unsatisfiable range and reports the version field.
fn cases_tls12() -> Case[9] {
    return [
        prepared(0, 0, 0, 1, 1),
        prepared(1, 0, 1, 1, 1),
        prepared(2, 1, 0, 1, 1),
        prepared(3, 1, 1, 1, 1),
        refused(4, 2, 2, true, 2),
        refused(5, 0, 2, true, 2),
        refused(6, 2, 1, true, 2),
        refused(7, 0, 0, false, 1),
        refused(8, 2, 1, false, 2)
    ];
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
    print("provider max=", version_name(provider_max));
    let cases = if provider_max == 2 {
        cases_tls13()
    } else {
        cases_tls12()
    };
    for case in cases {
        run_case(bundle, argv[1], provider_max, case);
    }
    print("tls policy replay passed on provider ", version_name(provider_max), ": ", cases.len, " cases");
}
