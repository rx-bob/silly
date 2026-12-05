namespace order;

import cases from "../policy_cases";
import saul from "../../../../saul.goose";
import tls from "../../../tls";

// Ordering binding for the CipherHandshake machine. Both provider inputs are
// measured - its inherited order and its tie choice - so no model constant can
// disagree with the provider, and each tuple is replayed after production
// applied exactly that pair in that order. The driver prints the selected suite
// so scripts/verify-tls-policy.sh can confirm the same tuple negotiates it.

extern fn silly_tls_provider_server_preference() -> i64;

extern fn silly_tls_provider_default_wide_first() -> i64;

extern fn silly_tls_context_server_preference(context: i64) -> i64;

// --- Ordering binding -------------------------------------------------------
// The provider decides the inherited order and the tie choice, so both reach the
// model as measured inputs. Each tuple is then replayed through the
// CipherHandshake machine, and the suite the machine selects is the suite the
// fixture/client probe in scripts/verify-tls-policy.sh negotiates: the model and
// production are asserted against each other, not against a constant.

// The provider's tie choice, measured: a provider whose own option word is clear
// follows the peer's order when its preference is untouched.
fn client_default_order() -> bool {
    return silly_tls_provider_server_preference() == 0;
}

// The provider's inherited order, measured from a fresh default context's applied
// list, so no model constant can disagree with the provider.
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

// Ordered suite pairs in both spellings: 1 TLS 1.2 (128 then 256), 2 TLS 1.2 (256
// then 128), 3 TLS 1.3 (128 then 256), 4 TLS 1.3 (256 then 128). One code fixes
// the model variants and the exact names the provider is given.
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

// One measured ordering tuple: the configured order, the peer's reversed offer,
// the preference mode (1 server, 2 client) and the suite both sides must select.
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

// The policy preference code the model and the fixture use: 2 server order, 1
// client order. The tuple's mode is a label, so it must not be mistaken for it.
fn ordering_preference_code(mode: i64) -> i64 {
    if mode == 1 {
        return 2;
    }
    return 1;
}

// Production must have applied exactly the requested pair in the requested order
// and carry the option bit the mode names, so the model's inputs are the applied
// lists and not the table's intention.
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

// The accepted envelope the replay compares against: the machine state exactly as
// the proof's actions leave it.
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

// Replay one tuple through the CipherHandshake machine: the offers arrive as the
// provider applied them, then the choosing step must negotiate the named suite.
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

// The ordering binding itself: both provider inputs are measured, every tuple the
// provider can prepare replays through the machine, and the suite the machine
// selects is printed for the verifier's fixture/client probe to confirm.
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
