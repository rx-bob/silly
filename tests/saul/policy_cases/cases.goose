namespace cases;

import tls from "../../../tls";

// Hand-written capability tables for the startup policy replay. Each table
// states its expectations independently of the Saul model, and both suite cases
// and provider-maximum cases live here so the replay file stays a driver.

// Test-only read-back of the suites a prepared context holds, linked from
// tls/native/test_accessors.c beside server_tls.c by test builds only.
extern fn silly_tls_context_cipher_count(context: i64, generation: i64) -> i64;

extern fn silly_tls_context_ciphers_match(context: i64, generation: i64,
    requested: const u8[:]) -> i64;

extern fn silly_tls_suite_supported_slice(name: const u8[:], generation: i64) -> i64;

extern fn silly_tls_context_min_version(context: i64) -> i64;

extern fn silly_tls_context_max_version(context: i64) -> i64;

// The pair rows need a second suite per generation. A provider built without one
// must say so here instead of failing later as a widening.
fn assert_pair_suites(provider_max: i64) {
    if silly_tls_suite_supported_slice(TLS12_SUITE_OTHER, 1) != 1 {
        print("production mismatch missing second TLS 1.2 suite ", TLS12_SUITE_OTHER);
        assert(false);
    }
    if provider_max == 2 && silly_tls_suite_supported_slice(TLS13_SUITE_OTHER, 2) != 1 {
        print("production mismatch missing second TLS 1.3 suite ", TLS13_SUITE_OTHER);
        assert(false);
    }
}

// The exact suites the capability tables configure, and the two-suite lists a
// published context may hold per generation. Goose constants cannot concatenate,
// so each pair repeats its two names; assert_pair_suites keeps them honest.
const TLS12_SUITE: const u8[:] = "ECDHE-RSA-AES128-GCM-SHA256";
const TLS12_SUITE_OTHER: const u8[:] = "ECDHE-RSA-AES256-GCM-SHA384";
const TLS13_SUITE: const u8[:] = "TLS_AES_128_GCM_SHA256";
const TLS13_SUITE_OTHER: const u8[:] = "TLS_AES_256_GCM_SHA384";
const TLS12_PAIR: const u8[:] = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384";
const TLS13_PAIR: const u8[:] = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";

fn applied_count(context: i64, generation: i64) -> i64 {
    return silly_tls_context_cipher_count(context, generation);
}

// The model shape of a published list, taken from the suites the context really
// applied: a context that widened or reordered its list fails here, before the
// model runs on an input the capability table could have hidden.
fn applied_shape(context: i64, generation: i64, supplied: bool, requested: const u8[:]) -> i64 {
    if !supplied {
        return 0;
    }
    if silly_tls_context_ciphers_match(context, generation, requested) != 1 {
        print("production mismatch applied suites count ", applied_count(context, generation),
            " requested ", requested);
        assert(false);
    }
    let count = applied_count(context, generation);
    if count == 1 {
        if silly_tls_context_ciphers_match(context, generation, TLS12_SUITE) == 1 {
            return 2;
        }
        if silly_tls_context_ciphers_match(context, generation, TLS13_SUITE) == 1 {
            return 5;
        }
    }
    if count == 2 {
        if silly_tls_context_ciphers_match(context, generation, TLS12_PAIR) == 1 {
            return 11;
        }
        if silly_tls_context_ciphers_match(context, generation, TLS13_PAIR) == 1 {
            return 12;
        }
    }
    print("production mismatch unpublished suite shape for ", requested);
    assert(false);
    return 0;
}

// Abstract suite-list shapes: 0 inherited, 1 supplied empty, 2 one TLS 1.2,
// 3 two (TLS 1.2 then typo), 4 one typo, 5 one TLS 1.3, 6 two (TLS 1.3 then
// typo), 7 two (typo then TLS 1.2), 8 two (TLS 1.2 then malformed), 9 one
// malformed entry, 10 one selector keyword, 11 two TLS 1.2 suites, 12 two TLS
// 1.3 suites, 13 two (TLS 1.3 then a selector), 14 two (a selector then TLS
// 1.3). Each model suite stands for any supported suite of its generation.
fn suite_json(suite: i64) -> u8[>..] {
    if suite == 2 {
        return str("{\"$args\":[],\"$variant\":\"s13a\"}");
    }
    if suite == 3 {
        return str("{\"$args\":[],\"$variant\":\"typo\"}");
    }
    if suite == 4 {
        return str("{\"$args\":[],\"$variant\":\"malformed\"}");
    }
    if suite == 5 {
        return str("{\"$args\":[],\"$variant\":\"selector\"}");
    }
    return str("{\"$args\":[],\"$variant\":\"s12a\"}");
}

fn list_json(shape: i64) -> u8[>..] {
    if shape == 1 {
        return str("{\"$args\":[],\"$variant\":\"supplied_empty\"}");
    }
    if shape == 2 {
        return str("{\"$args\":[", suite_json(1), "],\"$variant\":\"one\"}");
    }
    if shape == 3 {
        return str("{\"$args\":[", suite_json(1), ",", suite_json(3), "],\"$variant\":\"two\"}");
    }
    if shape == 4 {
        return str("{\"$args\":[", suite_json(3), "],\"$variant\":\"one\"}");
    }
    if shape == 5 {
        return str("{\"$args\":[", suite_json(2), "],\"$variant\":\"one\"}");
    }
    if shape == 6 {
        return str("{\"$args\":[", suite_json(2), ",", suite_json(3), "],\"$variant\":\"two\"}");
    }
    if shape == 7 {
        return str("{\"$args\":[", suite_json(3), ",", suite_json(1), "],\"$variant\":\"two\"}");
    }
    if shape == 8 {
        return str("{\"$args\":[", suite_json(1), ",", suite_json(4), "],\"$variant\":\"two\"}");
    }
    if shape == 9 {
        return str("{\"$args\":[", suite_json(4), "],\"$variant\":\"one\"}");
    }
    if shape == 10 {
        return str("{\"$args\":[", suite_json(5), "],\"$variant\":\"one\"}");
    }
    if shape == 11 {
        return str("{\"$args\":[", suite_json(1), ",", suite_json(1), "],\"$variant\":\"two\"}");
    }
    if shape == 12 {
        return str("{\"$args\":[", suite_json(2), ",", suite_json(2), "],\"$variant\":\"two\"}");
    }
    if shape == 13 {
        return str("{\"$args\":[", suite_json(2), ",", suite_json(5), "],\"$variant\":\"two\"}");
    }
    if shape == 14 {
        return str("{\"$args\":[", suite_json(5), ",", suite_json(2), "],\"$variant\":\"two\"}");
    }
    return str("{\"$args\":[],\"$variant\":\"inherited_default\"}");
}

// Abstract group identities: 1 X25519, 2 secp256r1, 3 a hybrid group the model
// records as implemented, 4 an exact name the linked provider does not
// implement, 5 a malformed entry the syntax stage rejects.
fn group_json(group: i64) -> u8[>..] {
    if group == 2 {
        return str("{\"$args\":[],\"$variant\":\"gsecp256r1\"}");
    }
    if group == 3 {
        return str("{\"$args\":[],\"$variant\":\"gmlkem768\"}");
    }
    if group == 4 {
        return str("{\"$args\":[],\"$variant\":\"gunknown\"}");
    }
    if group == 5 {
        return str("{\"$args\":[],\"$variant\":\"gmalformed\"}");
    }
    return str("{\"$args\":[],\"$variant\":\"gx25519\"}");
}

// Abstract group-list shapes: 0 inherited, 1 supplied empty, 2 one X25519,
// 3 two (X25519 then secp256r1), 4 one unimplemented name, 5 two (X25519 then
// unimplemented), 6 one malformed entry, 7 two (unimplemented then X25519),
// 8 two (X25519 then malformed), 9 one hybrid group.
fn group_list_json(shape: i64) -> u8[>..] {
    if shape == 1 {
        return str("{\"$args\":[],\"$variant\":\"empty_list\"}");
    }
    if shape == 2 {
        return str("{\"$args\":[", group_json(1), "],\"$variant\":\"single\"}");
    }
    if shape == 3 {
        return str("{\"$args\":[", group_json(1), ",", group_json(2), "],\"$variant\":\"pair\"}");
    }
    if shape == 4 {
        return str("{\"$args\":[", group_json(4), "],\"$variant\":\"single\"}");
    }
    if shape == 5 {
        return str("{\"$args\":[", group_json(1), ",", group_json(4), "],\"$variant\":\"pair\"}");
    }
    if shape == 6 {
        return str("{\"$args\":[", group_json(5), "],\"$variant\":\"single\"}");
    }
    if shape == 7 {
        return str("{\"$args\":[", group_json(4), ",", group_json(1), "],\"$variant\":\"pair\"}");
    }
    if shape == 8 {
        return str("{\"$args\":[", group_json(1), ",", group_json(5), "],\"$variant\":\"pair\"}");
    }
    if shape == 9 {
        return str("{\"$args\":[", group_json(3), "],\"$variant\":\"single\"}");
    }
    return str("{\"$args\":[],\"$variant\":\"provider_default\"}");
}

struct Case {
    id: i64,
    min_code: i64,
    max_code: i64,
    credentials_ok: bool,
    published: bool,
    field: i64,
    error_index: i64 = -1,
    resolved_min: i64 = 0,
    resolved_max: i64 = 0,
    cipher12: const u8[:] = "",
    cipher12_supplied: bool = false,
    cipher12_shape: i64 = 0,
    cipher13: const u8[:] = "",
    cipher13_supplied: bool = false,
    cipher13_shape: i64 = 0,
    groups: const u8[:] = "",
    groups_supplied: bool = false,
    groups_shape: i64 = 0,
    preference: i64 = 0,
    raw: bool = false,
    unusable_chain: bool = false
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

// A refused case whose first failing list entry is named.
fn refused_at(id: i64, minimum: i64, maximum: i64, credentials_ok: bool, field: i64,
    index: i64) -> Case {
    var result = refused(id, minimum, maximum, credentials_ok, field);
    result.error_index = index;
    return result;
}

// Supplied TLS 1.2 list plus the abstract shape the model must reproduce.
fn with12(case: Case, list: const u8[:], shape: i64) -> Case {
    var result = case;
    result.cipher12 = list;
    result.cipher12_supplied = true;
    result.cipher12_shape = shape;
    return result;
}

// Supplied TLS 1.3 list plus the abstract shape the model must reproduce.
fn with13(case: Case, list: const u8[:], shape: i64) -> Case {
    var result = case;
    result.cipher13 = list;
    result.cipher13_supplied = true;
    result.cipher13_shape = shape;
    return result;
}

// Supplied group list plus the abstract shape the model must reproduce.
fn with_groups(case: Case, list: const u8[:], shape: i64) -> Case {
    var result = case;
    result.groups = list;
    result.groups_supplied = true;
    result.groups_shape = shape;
    return result;
}

// A cipher selection preference code: 0 provider default, 1 client order, 2
// server order. A code outside 0-2 is the native builder's own rejection, so it
// carries no index.
fn with_preference(case: Case, code: i64) -> Case {
    var result = case;
    result.preference = code;
    return result;
}

// A case the public enum cannot express: the replay reaches the native builder
// directly, as the fixture's `code:N` token does.
fn with_raw_preference(case: Case, code: i64) -> Case {
    var result = case;
    result.preference = code;
    result.raw = true;
    return result;
}

// A case whose chain slice is unusable: the replay passes an empty slice instead
// of the certificate path, so the credential stage fails on the copy rather than
// on the key material. The model sees the same `credentials_ok` input either way,
// and the diagnostic order is what these cases pin.
fn with_unusable_chain(case: Case) -> Case {
    var result = case;
    result.unusable_chain = true;
    return result;
}

// Abstract preference identities for the model state.
fn preference_json(code: i64) -> u8[>..] {
    if code == 2 {
        return str("{\"$args\":[],\"$variant\":\"pref_server\"}");
    }
    if code == 1 {
        return str("{\"$args\":[],\"$variant\":\"pref_client\"}");
    }
    if code > 2 || code < 0 {
        return str("{\"$args\":[],\"$variant\":\"pref_invalid\"}");
    }
    return str("{\"$args\":[],\"$variant\":\"pref_default\"}");
}

// Hand-written expectations for a provider whose maximum is TLS 1.3. Cases 9+
// cover configured suite lists: shapes are 0 inherited, 1 supplied empty,
// 2 one TLS 1.2, 3 two (TLS 1.2 then typo), 4 one typo, 5 one TLS 1.3,
// 6 two (TLS 1.3 then typo), 7 two (typo then TLS 1.2), 8 two (TLS 1.2 then a
// malformed entry), 9 one malformed entry, 10 one selector keyword,
// 11 two TLS 1.2 suites, 12 two TLS 1.3 suites, 13 two (TLS 1.3 then a
// selector), 14 two (a selector then TLS 1.3).
// Cases 26-28 pin the classes the syntax stage and the setter distinguish: a
// selector the TLS 1.2 setter expands is refused by name at index 0, and a
// separator inside an entry is refused by the syntax stage at its index.
// Cases 29-31 pin the TLS 1.3 selector classes: the TLS 1.3 setter expands no
// keyword, so a selector-only list carries no index while a mixed list is named
// at the selector's position. Cases 32-33 are published two-suite lists.
// Cases 34-42 cover the group list, which is one context-wide setting: shapes 0
// inherited, 1 supplied empty, 2 one X25519, 3 two (X25519 then secp256r1),
// 4 one unimplemented name, 5 two (X25519 then unimplemented), 6 one malformed
// entry, 7 two (unimplemented then X25519), 8 two (X25519 then malformed),
// 9 one hybrid group. Names resolve ASCII case-insensitively against the
// provider's implemented names, so "x25519" is the same entry and an alias such
// as "P-256" resolves to its canonical group; markers, separators, NUL and empty
// entries are refused at their index. Cases 44-48 cover the cipher selection
// preference: explicit client and server order over a two-suite list, the native
// builder's rejection of an out-of-range code, an explicit preference with
// omitted lists, and a preference combined with a two-suite list. On a TLS
// 1.2-only provider the TLS 1.3 pair is outside the bounds, so cases 44 and 45
// replay the cipher diagnostic there and case 48 states the order in TLS 1.2.
// Cases 49-52 are the reference route's pinned policy: TLS 1.3 only with one
// suite and one group, then the same tuple with exactly one coordinate changed -
// the ceiling dropped to TLS 1.2, a TLS 1.2 suite named for the TLS 1.3 slot, and
// an unimplemented group name. Cases 53-54 pin the diagnostic order against an
// unusable chain slice: a supplied list with a typo at index 1 is reported before
// the credential, while an omitted list still leaves the credential diagnostic
// last. Case 17 states the same order for a readable but mismatched key.
fn cases_tls13() -> Case[54] {
    return [
        prepared(0, 0, 0, 1, 2),
        prepared(1, 0, 1, 1, 1),
        prepared(2, 1, 0, 1, 2),
        prepared(3, 1, 1, 1, 1),
        prepared(4, 2, 2, 2, 2),
        prepared(5, 0, 2, 1, 2),
        refused(6, 2, 1, true, 2),
        refused(7, 0, 0, false, 1),
        refused(8, 2, 1, false, 2),
        with12(prepared(9, 0, 0, 1, 2), TLS12_SUITE, 2),
        with13(prepared(10, 0, 0, 1, 2), TLS13_SUITE, 5),
        with12(refused_at(11, 0, 0, true, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3),
        with12(refused(12, 0, 0, true, 3), TLS13_SUITE, 5),
        with13(refused(13, 0, 0, true, 3), TLS12_SUITE, 2),
        with12(refused(14, 0, 0, true, 3), "", 1),
        with13(refused(15, 0, 1, true, 3), TLS13_SUITE, 5),
        with12(refused_at(16, 0, 0, true, 3, 0), "NOT-A-CIPHER:ECDHE-RSA-AES128-GCM-SHA256", 7),
        with12(refused_at(17, 0, 0, false, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3),
        with12(with13(prepared(18, 0, 0, 1, 2), TLS13_SUITE, 5), TLS12_SUITE, 2),
        with12(refused_at(19, 0, 0, true, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:-AES128-SHA", 8),
        with12(refused_at(20, 0, 0, true, 3, 0), "-AES128-SHA", 9),
        with12(refused(21, 2, 0, true, 3), TLS12_SUITE, 2),
        with13(with12(refused(22, 0, 0, true, 3), "", 1), "-AES128-SHA", 9),
        with13(with12(refused_at(23, 0, 0, true, 3, 0), "-AES128-SHA", 9), "", 1),
        with12(refused_at(24, 2, 0, true, 3, 0), "-AES128-SHA", 9),
        with12(refused(25, 2, 1, true, 2), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3),
        with12(refused_at(26, 0, 0, true, 3, 0), "HIGH", 10),
        with12(refused_at(27, 0, 0, true, 3, 0), "AES128,AES256", 9),
        with12(refused_at(28, 0, 0, true, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:AES128 SHA256", 8),
        with13(refused(29, 0, 0, true, 3), "HIGH", 10),
        with13(refused_at(30, 0, 0, true, 3, 1), "TLS_AES_128_GCM_SHA256:HIGH", 13),
        with13(refused_at(31, 0, 0, true, 3, 0), "HIGH:TLS_AES_128_GCM_SHA256", 14),
        with12(prepared(32, 0, 0, 1, 2), TLS12_PAIR, 11),
        with13(prepared(33, 0, 0, 1, 2), TLS13_PAIR, 12),
        with_groups(prepared(34, 0, 0, 1, 2), "X25519", 2),
        with_groups(refused_at(35, 0, 0, true, 4, 1), "X25519:NOT-A-GROUP", 5),
        with_groups(refused_at(36, 0, 0, true, 4, 0), "NOT-A-GROUP:X25519", 7),
        with_groups(refused(37, 0, 0, true, 4), "", 1),
        with_groups(refused_at(38, 0, 0, true, 4, 0), "?X25519", 6),
        with_groups(refused_at(39, 0, 0, true, 4, 1), "X25519:secp256r1,ffdhe2048", 8),
        with_groups(prepared(40, 0, 0, 1, 2), "X25519:secp256r1", 3),
        with_groups(refused_at(41, 0, 0, true, 4, 0), "-X25519", 6),
        with_groups(refused_at(42, 0, 0, true, 4, 0), "NOT-A-GROUP", 4),
        with_preference(with13(prepared(44, 0, 0, 1, 2), TLS13_PAIR, 12), 1),
        with_preference(with13(prepared(45, 0, 0, 1, 2), TLS13_PAIR, 12), 2),
        with_raw_preference(refused(46, 0, 0, true, 5), 7),
        with_preference(prepared(47, 0, 0, 1, 2), 1),
        with_preference(with12(prepared(48, 0, 0, 1, 2), TLS12_PAIR, 11), 2),
        with_groups(with13(prepared(49, 2, 2, 2, 2), TLS13_SUITE, 5), "X25519", 2),
        with_groups(with13(refused(50, 2, 1, true, 2), TLS13_SUITE, 5), "X25519", 2),
        with_groups(with13(refused(51, 0, 0, true, 3), TLS12_SUITE, 2), "X25519", 2),
        with_groups(with13(refused_at(52, 2, 2, true, 4, 0), TLS13_SUITE, 5), "NOT-A-GROUP", 4),
        with_unusable_chain(with13(refused_at(53, 0, 0, false, 3, 1), "TLS_AES_128_GCM_SHA256:NOT-A-CIPHER", 6)),
        with_unusable_chain(refused(54, 0, 0, false, 1))
    ];
}

// A TLS 1.2-only provider cannot publish the pinned reference policy, so cases
// 49, 50 and 52 report the version diagnostic that precedes their other
// coordinates, while case 51 keeps the cipher diagnostic of its supplied TLS 1.3
// list because its bounds are omitted.
fn cases_tls12() -> Case[54] {
    return [
        prepared(0, 0, 0, 1, 1),
        prepared(1, 0, 1, 1, 1),
        prepared(2, 1, 0, 1, 1),
        prepared(3, 1, 1, 1, 1),
        refused(4, 2, 2, true, 2),
        refused(5, 0, 2, true, 2),
        refused(6, 2, 1, true, 2),
        refused(7, 0, 0, false, 1),
        refused(8, 2, 1, false, 2),
        with12(prepared(9, 0, 0, 1, 1), TLS12_SUITE, 2),
        with13(refused(10, 0, 0, true, 3), TLS13_SUITE, 5),
        with12(refused_at(11, 0, 0, true, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3),
        with12(refused(12, 0, 0, true, 3), TLS13_SUITE, 5),
        with13(refused(13, 0, 0, true, 3), TLS12_SUITE, 2),
        with12(refused(14, 0, 0, true, 3), "", 1),
        with13(refused(15, 0, 1, true, 3), TLS13_SUITE, 5),
        with12(refused_at(16, 0, 0, true, 3, 0), "NOT-A-CIPHER:ECDHE-RSA-AES128-GCM-SHA256", 7),
        with12(refused_at(17, 0, 0, false, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3),
        with12(with13(refused(18, 0, 0, true, 3), TLS13_SUITE, 5), TLS12_SUITE, 2),
        with12(refused_at(19, 0, 0, true, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:-AES128-SHA", 8),
        with12(refused_at(20, 0, 0, true, 3, 0), "-AES128-SHA", 9),
        with12(refused(21, 2, 0, true, 2), TLS12_SUITE, 2),
        with13(with12(refused(22, 0, 0, true, 3), "", 1), "-AES128-SHA", 9),
        with13(with12(refused_at(23, 0, 0, true, 3, 0), "-AES128-SHA", 9), "", 1),
        with12(refused_at(24, 2, 0, true, 3, 0), "-AES128-SHA", 9),
        with12(refused(25, 2, 1, true, 2), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3),
        with12(refused_at(26, 0, 0, true, 3, 0), "HIGH", 10),
        with12(refused_at(27, 0, 0, true, 3, 0), "AES128,AES256", 9),
        with12(refused_at(28, 0, 0, true, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:AES128 SHA256", 8),
        with13(refused(29, 0, 0, true, 3), "HIGH", 10),
        with13(refused(30, 0, 0, true, 3), "TLS_AES_128_GCM_SHA256:HIGH", 13),
        with13(refused(31, 0, 0, true, 3), "HIGH:TLS_AES_128_GCM_SHA256", 14),
        with12(prepared(32, 0, 0, 1, 1), TLS12_PAIR, 11),
        with13(refused(33, 0, 0, true, 3), TLS13_PAIR, 12),
        with_groups(prepared(34, 0, 0, 1, 1), "X25519", 2),
        with_groups(refused_at(35, 0, 0, true, 4, 1), "X25519:NOT-A-GROUP", 5),
        with_groups(refused_at(36, 0, 0, true, 4, 0), "NOT-A-GROUP:X25519", 7),
        with_groups(refused(37, 0, 0, true, 4), "", 1),
        with_groups(refused_at(38, 0, 0, true, 4, 0), "?X25519", 6),
        with_groups(refused_at(39, 0, 0, true, 4, 1), "X25519:secp256r1,ffdhe2048", 8),
        with_groups(prepared(40, 0, 0, 1, 1), "X25519:secp256r1", 3),
        with_groups(refused_at(41, 0, 0, true, 4, 0), "-X25519", 6),
        with_groups(refused_at(42, 0, 0, true, 4, 0), "NOT-A-GROUP", 4),
        with_preference(with13(refused(44, 0, 0, true, 3), TLS13_PAIR, 12), 1),
        with_preference(with13(refused(45, 0, 0, true, 3), TLS13_PAIR, 12), 2),
        with_raw_preference(refused(46, 0, 0, true, 5), 7),
        with_preference(prepared(47, 0, 0, 1, 1), 1),
        with_preference(with12(prepared(48, 0, 0, 1, 1), TLS12_PAIR, 11), 2),
        with_groups(with13(refused(49, 2, 2, true, 2), TLS13_SUITE, 5), "X25519", 2),
        with_groups(with13(refused(50, 2, 1, true, 2), TLS13_SUITE, 5), "X25519", 2),
        with_groups(with13(refused(51, 0, 0, true, 3), TLS12_SUITE, 2), "X25519", 2),
        with_groups(with13(refused(52, 2, 2, true, 2), TLS13_SUITE, 5), "NOT-A-GROUP", 4),
        with_unusable_chain(with12(refused_at(53, 0, 0, false, 3, 1), "ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER", 3)),
        with_unusable_chain(refused(54, 0, 0, false, 1))
    ];
}
