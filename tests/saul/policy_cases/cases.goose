namespace cases;

// Hand-written capability tables for the startup policy replay. Each table
// states its expectations independently of the Saul model, and both suite cases
// and provider-maximum cases live here so the replay file stays a driver.

// Test-only read-back of the suites a prepared context holds, linked from
// tls/native/test_accessors.c beside server_tls.c by test builds only.
extern fn silly_tls_context_cipher_count(context: i64, generation: i64) -> i64;

extern fn silly_tls_context_ciphers_match(context: i64, generation: i64,
    requested: const u8[:]) -> i64;

extern fn silly_tls_suite_supported_slice(name: const u8[:], generation: i64) -> i64;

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
    cipher13_shape: i64 = 0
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
fn cases_tls13() -> Case[34] {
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
        with13(prepared(33, 0, 0, 1, 2), TLS13_PAIR, 12)
    ];
}

fn cases_tls12() -> Case[34] {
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
        with13(refused(33, 0, 0, true, 3), TLS13_PAIR, 12)
    ];
}

