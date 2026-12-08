namespace ordered_prefix_selector_subject;

import silly from "../../../../";

import std;

struct Candidate {
    scope: i64,
    route_id: i64,
    path: const u8[:],
    boundary: i64,
}
const CANDIDATES: Candidate[6] = [
    Candidate {
        scope: 0,
        route_id: 0,
        path: "/",
        boundary: 3
    },
    Candidate {
        scope: 0,
        route_id: 1,
        path: "/shop",
        boundary: 2
    },
    Candidate {
        scope: 0,
        route_id: 2,
        path: "/shop/",
        boundary: 3
    },
    Candidate {
        scope: 0,
        route_id: 3,
        path: "/shop/icons",
        boundary: 2
    },
    Candidate {
        scope: 0,
        route_id: 4,
        path: "/shop/icon",
        boundary: 0
    },
    Candidate {
        scope: 1,
        route_id: 5,
        path: "/shop/icons",
        boundary: 2
    },
];

struct SelectorProjection {
    host: i64,
    found: bool,
    identity: i64,
    length: i64,
}

fn selector_trace() -> u8[>..] {
    var trace: u8[>..] = [];
    append_selector_row(trace, "init", "[0]", actual_select(0));
    for index in CANDIDATES.len {
        let candidate = CANDIDATES[index];
        let action = str("{\"name\":\"consider\",\"args\":[", candidate.scope, ",",
            candidate.route_id, ",", candidate.path.len, ",", candidate.boundary, "]}");
        append_selector_row(trace, str("candidate-", index), action, actual_select(index + 1));
    }
    return trace;
}

fn actual_select(count: i64) -> SelectorProjection {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    for index in min(count, 5) {
        let candidate = CANDIDATES[index];
        router.prefix(candidate.path, [candidate.route_id]);
    }
    if count == 6 {
        router.host("second.test") {
            other =>
            other.alias("second.test");
            other.prefix(CANDIDATES[5].path, [CANDIDATES[5].route_id]);
        };
    }
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let selected = silly::match_route(plan, "GET", "/shop/%69cons/photo?size=small");
    if selected.result != silly::RouteMatchResult.Matched {
        assert(selected.result == silly::RouteMatchResult.NotFound);
        return SelectorProjection {
            host: selected.scope,
            found: false,
            identity: 0,
            length: 0
        };
    }
    let entry = plan.entries[selected.route_id];
    assert(plan.prefix_actions[entry.prefix_action_start] == selected.route_id);
    if selected.route_id == 3 {
        assert(selected.raw_suffix_start == 13);
    }
    return SelectorProjection {
        host: selected.scope,
        found: true,
        identity: selected.route_id,
        length: entry.path_bytes,
    };
}

fn append_selector_row(out: u8[>..]&, label: u8[:], action: u8[:], state: SelectorProjection) {
    format(out, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"host\":",
        state.host, ",\"found\":", state.found, ",\"identity\":", state.identity,
        ",\"length\":", state.length, "}}\n");
}
