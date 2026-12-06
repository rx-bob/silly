namespace order;

import cases from "../cases";
import saul from "../../../../../../saul.goose";

import tls.tls;

extern fn silly_tls_provider_server_preference() -> i64;

extern fn silly_tls_provider_default_wide_first() -> i64;

extern fn silly_tls_context_server_preference(context: i64) -> i64;

fn client_default_order() -> bool {
    return silly_tls_provider_server_preference() == 0;
}

fn provider_wide_first() -> bool {
    return silly_tls_provider_default_wide_first() == 1;
}

fn ordering_bool(value: bool) -> const u8[:] {
    if value {
        return "true";
    }
    return "false";
}

fn ordering_mode(mode: i64) -> const u8[:] {
    if mode == 1 {
        return "server";
    }
    return "client";
}

fn ordering_generation(generation: i64) -> const u8[:] {
    if generation == 2 {
        return "tls13";
    }
    return "tls12";
}

fn pair_names(pair: i64) -> const u8[:] {
    if pair == 1 {
        return "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384";
    }
    if pair == 2 {
        return "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256";
    }
    if pair == 3 {
        return "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";
    }
    return "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256";
}

fn variant_json(name: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[],\"$variant\":\"", name, "\"}");
}

fn pair_json(pair: i64) -> u8[>..] {
    if pair == 1 {
        return str("{\"$args\":[", variant_json("s12a"), ",", variant_json("s12b"), "],\"$variant\":\"two\"}");
    }
    if pair == 2 {
        return str("{\"$args\":[", variant_json("s12b"), ",", variant_json("s12a"), "],\"$variant\":\"two\"}");
    }
    if pair == 3 {
        return str("{\"$args\":[", variant_json("s13a"), ",", variant_json("s13b"), "],\"$variant\":\"two\"}");
    }
    return str("{\"$args\":[", variant_json("s13b"), ",", variant_json("s13a"), "],\"$variant\":\"two\"}");
}

fn suite_option_json(name: const u8[:]) -> u8[>..] {
    if name == "" {
        return str("{\"$args\":[],\"$variant\":\"none\"}");
    }
    return str("{\"$args\":[", variant_json(name), "],\"$variant\":\"some\"}");
}

struct OrderCase {
    id: i64,
    mode: i64,
    generation: i64,
    configured: i64,
    client: i64,
    variant: const u8[:],
    name: const u8[:]
}

fn ordering_cases() -> OrderCase[4] {
    return [
        OrderCase {
            id: 1,
            mode: 1,
            generation: 1,
            configured: 1,
            client: 2,
            variant: "s12a",
            name: cases::TLS12_SUITE
        },
        OrderCase {
            id: 2,
            mode: 2,
            generation: 1,
            configured: 1,
            client: 2,
            variant: "s12b",
            name: cases::TLS12_SUITE_OTHER
        },
        OrderCase {
            id: 3,
            mode: 1,
            generation: 2,
            configured: 3,
            client: 4,
            variant: "s13a",
            name: cases::TLS13_SUITE
        },
        OrderCase {
            id: 4,
            mode: 2,
            generation: 2,
            configured: 3,
            client: 4,
            variant: "s13b",
            name: cases::TLS13_SUITE_OTHER
        }
    ];
}

fn ordering_preference(mode: i64) -> silly_tls::Preference {
    if mode == 1 {
        return silly_tls::Preference.ServerOrder;
    }
    return silly_tls::Preference.ClientOrder;
}

fn ordering_preference_code(mode: i64) -> i64 {
    if mode == 1 {
        return 2;
    }
    return 1;
}

fn assert_ordering_applied(directory: const u8[:], c: OrderCase) {
    var policy = silly_tls::Policy {
    };
    policy.preference = ordering_preference(c.mode);
    if c.generation == 1 {
        policy.ciphers12 = pair_names(c.configured);
        policy.ciphers12_supplied = true;
    } else {
        policy.ciphers13 = pair_names(c.configured);
        policy.ciphers13_supplied = true;
    }
    let context, error = silly_tls::prepare_with_policy(str(directory, "/server.pem"),
        str(directory, "/server.key"), policy);
    if context.handle == 0 {
        print("production mismatch ordering case ", c.id, " did not prepare");
        assert(false);
    }
    let shape = cases::applied_shape(context.handle, c.generation, true, pair_names(c.configured));
    let bit = silly_tls_context_server_preference(context.handle);
    silly_tls::free_context(context);
    let expected_shape = if c.generation == 1 {
        11
    } else {
        12
    };
    let expected_bit = if c.mode == 1 {
        1
    } else {
        0
    };
    if shape != expected_shape || bit != expected_bit {
        print("production mismatch ordering case ", c.id, " shape ", shape, " bit ", bit);
        assert(false);
    }
}

fn accepted_handshake(c: OrderCase, selected: const u8[:], published: bool, client_default: bool,
    wide: bool) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"configured\":", pair_json(c.configured),
        ",\"client\":", pair_json(c.client),
        ",\"preference\":", cases::preference_json(ordering_preference_code(c.mode)),
        ",\"client_default_order\":", ordering_bool(client_default),
        ",\"provider_wide_first\":", ordering_bool(wide),
        ",\"negotiated\":", suite_option_json(selected),
        ",\"published\":", ordering_bool(published), "}}");
}

fn ordering_init(c: OrderCase, client_default: bool, wide: bool) -> u8[>..] {
    return str("[", pair_json(c.configured), ",", pair_json(c.client), ",",
        cases::preference_json(ordering_preference_code(c.mode)), ",", ordering_bool(client_default), ",",
        ordering_bool(wide), "]");
}

fn ordering_offers(c: OrderCase) -> u8[>..] {
    return str("{\"name\":\"configure_offers\",\"args\":[", pair_json(c.configured), ",",
        pair_json(c.client), ",", cases::preference_json(ordering_preference_code(c.mode)), "]}");
}

fn ordering_check(reply: u8[>..]&, case_id: i64, label: const u8[:], verdict: bool) {
    if saul::reply_status(reply, verdict) != 0 {
        print("model mismatch ordering case ", case_id, " ", label, ": ", reply);
        assert(false);
    }
}

fn replay_ordering(bundle: i64, c: OrderCase, client_default: bool, wide: bool) {
    let replay = saul::replay_start(bundle, "CipherHandshake");
    if replay == 0 {
        print("model mismatch ordering case ", c.id, " no replay handle");
        assert(false);
    }
    defer saul::replay_free(replay);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, ordering_init(c, client_default, wide), reply));
    ordering_check(reply, c.id, "init", false);
    reply.clear();
    assert(saul::replay_finish_init(replay, accepted_handshake(c, "", false, client_default, wide),
        reply));
    ordering_check(reply, c.id, "init state", true);
    reply.clear();
    assert(saul::replay_begin_action(replay, ordering_offers(c), reply));
    ordering_check(reply, c.id, "configure begin", false);
    reply.clear();
    assert(saul::replay_finish_action(replay, accepted_handshake(c, "", false, client_default, wide),
        reply));
    ordering_check(reply, c.id, "configure state", true);
    reply.clear();
    assert(saul::replay_begin_action(replay, "{\"name\":\"choose_suite\",\"args\":[]}", reply));
    ordering_check(reply, c.id, "choose begin", false);
    reply.clear();
    assert(saul::replay_finish_action(replay,
        accepted_handshake(c, c.variant, true, client_default, wide), reply));
    ordering_check(reply, c.id, "negotiated", true);
}

fn assert_ordering(bundle: i64, provider_max: i64, directory: const u8[:]) {
    let client_default = client_default_order();
    let wide = provider_wide_first();
    print("provider default order wide=", ordering_bool(wide), " client=",
        ordering_bool(client_default));
    let tuples = ordering_cases();
    for c in tuples {
        if c.generation > provider_max {
            print("ordering ", ordering_mode(c.mode), " ", ordering_generation(c.generation),
                " expected ", c.name, " skipped: provider ", ordering_generation(provider_max));
            continue;
        }
        assert_ordering_applied(directory, c);
        replay_ordering(bundle, c, client_default, wide);
        print("ordering ", ordering_mode(c.mode), " ", ordering_generation(c.generation),
            " expected ", c.name);
    }
}
