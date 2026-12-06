namespace reference;

import cases from "../cases";
import saul from "../../../../../../saul.goose";

fn variant_json(name: const u8[:]) -> u8[>..] {
    return str("{\"$args\":[],\"$variant\":\"", name, "\"}");
}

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

fn init_observation(offer: Offer) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":", reference::offer_state(offer, false), "}");
}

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

fn assert_reference_negotiation(bundle: i64) {
    for offer in reference::offers() {
        reference::replay_offer(bundle, offer);
    }
}
