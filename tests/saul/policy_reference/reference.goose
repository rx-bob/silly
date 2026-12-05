namespace reference;

import cases from "../policy_cases";
import saul from "../../../../saul.goose";

// Binding for the ReferenceNegotiation machine. The story's four offers - the
// pinned tuple and one coordinate changed in turn - replay through one step, and
// each outcome is printed for the verifier to compare with a real handshake
// between the pinned native fixture and the independent client.
//
// The offer's group reaches the model as the group the harness restricts the
// client to, not as a read-back of the applied list: OpenSSL 3.6 has no context
// group getter (SSL_get1_groups reports 0 on a fresh SSL from a prepared server
// context), so the replay holds publication, field and index for the list while
// the handshake evidence for the pinned group comes from the same run's offers.

fn variant_json(name: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[],\"$variant\":\"", name, "\"}");
}

// An optional model field: `none` when the offer state carries no peer value yet
// and `some` once a step recorded it.
fn option_json(value: const u8[:]) -> u8[>..] {
    if value == "" {
        return str("{\"$args\":[],\"$variant\":\"none\"}");
    }
    return str("{\"$args\":[", value, "],\"$variant\":\"some\"}");
}

fn version_variant(version: i64) -> const u8[:] {
    if version == 2 {
        return "v13";
    }
    return "v12";
}

fn suite_variant(suite: i64) -> const u8[:] {
    if suite == 2 {
        return "s13b";
    }
    return "s13a";
}

fn group_variant(group: i64) -> const u8[:] {
    if group == 2 {
        return "gsecp256r1";
    }
    return "gx25519";
}

fn text_json(value: bool) -> const u8[:] {
    if value {
        return "true";
    }
    return "false";
}

// One peer offer. Codes: version 1 TLS 1.2 and 2 TLS 1.3; suite 1 the pinned
// TLS_AES_128_GCM_SHA256 and 2 the other TLS 1.3 suite; group 1 the pinned X25519
// and 2 secp256r1. Offer 1 is the admissible tuple, 2-4 change exactly one of its
// three coordinates.
struct Offer {
    id: i64,
    version: i64,
    suite: i64,
    group: i64,
    accepted: bool
}

fn offers() -> Offer[4] {
    var list: Offer[4] = [
        Offer {
            id: 1,
            version: 2,
            suite: 1,
            group: 1,
            accepted: true
        },
        Offer {
            id: 2,
            version: 1,
            suite: 1,
            group: 1,
            accepted: false
        },
        Offer {
            id: 3,
            version: 2,
            suite: 2,
            group: 1,
            accepted: false
        },
        Offer {
            id: 4,
            version: 2,
            suite: 1,
            group: 2,
            accepted: false
        }
    ];
    return list;
}

fn init_json() -> u8[>..] {
    return str("[", reference::variant_json("v13"), ",", reference::variant_json("v13"), ",",
        cases::list_json(5), ",", cases::group_list_json(2), "]");
}

fn offer_action(offer: Offer) -> u8[>..] {
    return str("{\"name\":\"offer\",\"args\":[",
        reference::variant_json(reference::version_variant(offer.version)), ",",
        reference::variant_json(reference::suite_variant(offer.suite)), ",",
        reference::variant_json(reference::group_variant(offer.group)), "]}");
}

// The machine state after an offer: the policy side never moves, and the peer
// coordinates are recorded only by an accepted step.
fn offer_state(offer: Offer, recorded: bool) -> u8[>..] {
    var version: u8[>..] = [];
    var suite: u8[>..] = [];
    var group: u8[>..] = [];
    if recorded {
        version = reference::variant_json(reference::version_variant(offer.version));
        suite = reference::variant_json(reference::suite_variant(offer.suite));
        group = reference::variant_json(reference::group_variant(offer.group));
    }
    return str("{\"min\":", reference::variant_json("v13"), ",\"max\":",
        reference::variant_json("v13"), ",\"suites\":", cases::list_json(5), ",\"groups\":",
        cases::group_list_json(2), ",\"peer_version\":", reference::option_json(version),
        ",\"peer_suite\":", reference::option_json(suite), ",\"peer_group\":",
        reference::option_json(group), ",\"negotiated\":", reference::text_json(recorded), "}");
}

// The state init leaves: the policy side is set and no peer coordinate is recorded.
fn init_observation(offer: Offer) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":", reference::offer_state(offer, false), "}");
}

// The state the offer step must reach: an accepted step records the peer
// coordinates, a refused one leaves the state as init left it.
fn final_observation(offer: Offer) -> u8[>..] {
    if offer.accepted {
        return str("{\"status\":\"accepted\",\"state\":", reference::offer_state(offer, true), "}");
    }
    return str("{\"status\":\"rejected\",\"reason\":\"coordinates_not_admissible\",\"state\":",
        reference::offer_state(offer, false), "}");
}

fn check(reply: u8[>..]&, id: i64, label: const u8[:], verdict: bool) {
    if saul::reply_status(reply, verdict) != 0 {
        print("model mismatch reference offer ", id, " ", label, ": ", reply);
        assert(false);
    }
}

// Replay one offer through the machine: the pinned policy initializes the state,
// then the offer step must reach the outcome the real handshake showed.
fn replay_offer(bundle: i64, offer: Offer) {
    let replay = saul::replay_start(bundle, "ReferenceNegotiation");
    if replay == 0 {
        print("model mismatch reference offer ", offer.id, " no replay handle");
        assert(false);
    }
    defer saul::replay_free(replay);
    var reply: u8[>..] = [];
    assert(saul::replay_begin_init(replay, reference::init_json(), reply));
    reference::check(reply, offer.id, "init begin", false);
    reply.clear();
    assert(saul::replay_finish_init(replay, reference::init_observation(offer), reply));
    reference::check(reply, offer.id, "init state", true);
    reply.clear();
    assert(saul::replay_begin_action(replay, reference::offer_action(offer), reply));
    reference::check(reply, offer.id, "offer begin", false);
    reply.clear();
    assert(saul::replay_finish_action(replay, reference::final_observation(offer), reply));
    reference::check(reply, offer.id, "offer state", true);
    if offer.accepted {
        print("reference offer ", offer.id, " accepted");
    } else {
        print("reference offer ", offer.id, " refused");
    }
}

// Every offer replays, so a dropped or reordered offer changes this output and
// the verifier's comparison against the observed handshakes fails.
fn assert_reference_negotiation(bundle: i64) {
    for offer in reference::offers() {
        reference::replay_offer(bundle, offer);
    }
}
