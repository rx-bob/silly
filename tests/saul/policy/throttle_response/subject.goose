namespace throttle_response_subject;

import silly from "../../../..";

const ACTIVE_FAULT: i64 = 0;

struct HeaderParseState {
    accepted: bool = false,
    stripped: bool = false,
    rate_bps: i64 = 0,
    header_count: i64 = 0,
}

struct TokenBucketState {
    active: bool = false,
    tokens: i64 = 0,
    rem_milli: i64 = 0,
    wait_ms: i64 = 0,
}

struct SchedulingState {
    enabled: bool = false,
    disjoint: bool = true,
    isolated: bool = true,
    slots_allocated: i64 = 0,
}

fn add_parse_case_header(resp: silly::Response&, case_id: i64) -> bool {
    if case_id == 0 {
        let _ = silly::add_header(resp, "X-Traffic", "65536");
    } else if case_id == 1 {
        let _ = silly::add_header(resp, "x-traffic", " 4096\t");
    } else if case_id == 2 {
        let _ = silly::add_header(resp, "X-Traffic", "0");
    } else if case_id == 3 {
        let _ = silly::add_header(resp, "X-Traffic", "-100");
    } else if case_id == 4 {
        let _ = silly::add_header(resp, "X-Traffic", "100kb");
    } else if case_id == 5 {
        let _ = silly::add_header(resp, "X-Traffic", "100, 200");
    } else if case_id == 6 {
        let _ = silly::add_header(resp, "X-Traffic", "10737418241");
    } else if case_id == 7 {
        let _ = silly::add_header(resp, "X-Traffic", "4096");
        return false;
    } else {
        let _ = silly::add_header(resp, "X-Traffic", "8192");
    }
    return true;
}

fn eval_parse_case(case_id: i64) -> HeaderParseState {
    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
        ..
    };
    assert(silly::begin_response(resp, 200) == silly::ResponseError.None);
    assert(silly::add_header(resp, "Content-Type", "text/plain") == silly::ResponseError.None);
    let scope_on = add_parse_case_header(resp, case_id);

    if !scope_on {
        if ACTIVE_FAULT == 3 {
            let _ = silly::extract_and_strip_x_traffic(resp);
            return HeaderParseState {
                accepted: false,
                stripped: true,
                rate_bps: 0,
                header_count: silly::response_head_count(resp),
            };
        }
        return HeaderParseState {
            accepted: false,
            stripped: false,
            rate_bps: 0,
            header_count: silly::response_head_count(resp),
        };
    }

    let res = silly::extract_and_strip_x_traffic(resp);
    var accepted = res.valid;
    var stripped = res.stripped_count > 0;
    var rate = res.rate_bps;
    if ACTIVE_FAULT == 1 && case_id == 2 {
        accepted = true;
        rate = 0;
    }
    if ACTIVE_FAULT == 2 && case_id == 4 {
        stripped = false;
    }
    return HeaderParseState {
        accepted: accepted,
        stripped: stripped,
        rate_bps: rate,
        header_count: silly::response_head_count(resp),
    };
}

fn eval_bucket_case(case_id: i64) -> TokenBucketState {
    var slot = silly::ThrottleSlot {
    };
    if case_id == 0 {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
    } else if case_id == 1 {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
        silly::throttle_slot_consume(slot, 1000);
    } else if case_id == 2 {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
        silly::throttle_slot_consume(slot, 1000);
        silly::throttle_slot_refill(slot, 1050);
    } else if case_id == 3 {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
        silly::throttle_slot_consume(slot, 1000);
        silly::throttle_slot_refill(slot, 500);
        if ACTIVE_FAULT == 5 {
            slot.tokens = 500;
        }
    } else if case_id == 4 {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
        silly::throttle_slot_consume(slot, 1000);
        silly::throttle_slot_refill(slot, 1000 + 600000);
        if ACTIVE_FAULT == 6 {
            slot.tokens = 6000000;
        }
    } else if case_id == 5 {
        silly::throttle_slot_arm(slot, 1, 1000, 1, 1);
        silly::throttle_slot_consume(slot, 1);
        for step in 4 {
            silly::throttle_slot_refill(slot, 1000 + (step + 1) * 200);
        }
    } else if case_id == 6 {
        silly::throttle_slot_arm(slot, silly::THROTTLE_RATE_MAX, 1000, 1, 1);
    } else if case_id == 7 {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
        silly::throttle_slot_consume(slot, 1000);
    } else {
        silly::throttle_slot_arm(slot, 10000, 1000, 1, 1);
        silly::throttle_slot_release(slot);
    }

    let rem: i64 = if case_id == 7 {
        50
    } else {
        4096
    };
    var wait = silly::throttle_slot_wait_ms(slot, rem);
    if ACTIVE_FAULT == 4 && case_id == 1 {
        wait = 0;
    }
    return TokenBucketState {
        active: slot.active,
        tokens: slot.tokens,
        rem_milli: slot.rem_milli,
        wait_ms: wait,
    };
}

fn eval_sched_router_case(case_id: i64) -> SchedulingState {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    if case_id == 0 {
        router.throttle_response();
        router.get("/on", 1);
        router.scope("/off") {
            sub =>
                sub.throttle_response_off();
            sub.get("/fast", 2);
        };
        var plan = router.prepare();
        let view = silly::header_rewrite_view(plan);
        let l0 = silly::header_rewrite_leaf(plan, 0, 0, "/on");
        let l1 = silly::header_rewrite_leaf(plan, 0, 1, "/off/fast");
        return SchedulingState {
            enabled: silly::plan_throttle_response_enabled(plan),
            disjoint: true,
            isolated: silly::throttle_response_leaf_enabled(view, l0)
                && !silly::throttle_response_leaf_enabled(view, l1),
            slots_allocated: silly::throttle_h1_slot_count(plan, 64),
        };
    }
    if case_id == 1 {
        router.max_delegations(3);
        router.throttle_response();
        router.get("/a", 1);
        var plan = router.prepare();
        var disjoint = !silly::plan_basic_auth_enabled(plan) && !silly::plan_dos_detector_enabled(plan)
            && silly::plan_max_delegations(plan) == 3;
        if ACTIVE_FAULT == 9 {
            disjoint = false;
        }
        return SchedulingState {
            enabled: silly::plan_throttle_response_enabled(plan),
            disjoint: disjoint,
            isolated: true,
            slots_allocated: silly::throttle_h1_slot_count(plan, 64),
        };
    }
    router.get("/plain", 1);
    var plan = router.prepare();
    return SchedulingState {
        enabled: silly::plan_throttle_response_enabled(plan),
        disjoint: true,
        isolated: true,
        slots_allocated: silly::throttle_h1_slot_count(plan, 64),
    };
}

fn eval_sched_h1_case(case_id: i64) -> SchedulingState {
    var slots: silly::ThrottleSlot[1] = [silly::ThrottleSlot {
    }; 1];
    var hooks = silly::HookState {
        throttle_h1: slots,
        ..
    };
    var conn = silly::Connection {
        turn_ms: 1000,
        generation: 5,
        request_generation: 1,
        slot: 0,
        phase: silly::ConnectionPhase.Writing,
        head_bytes: 16,
        body_bytes: 4096,
        head_sent: 16,
        body_sent: 0,
        ..
    };
    silly::throttle_slot_arm(hooks.throttle_h1[0], 10000, 1000, 5, 1);
    silly::throttle_slot_consume(hooks.throttle_h1[0], 1000);
    if case_id == 2 {
        conn.request_generation = 2;
        var iso = !silly::h1_throttle_write_paused(hooks, conn);
        if ACTIVE_FAULT == 8 {
            iso = false;
        }
        return SchedulingState {
            enabled: true,
            disjoint: true,
            isolated: iso,
            slots_allocated: 64,
        };
    }
    return SchedulingState {
        enabled: true,
        disjoint: true,
        isolated: silly::h1_stream_producer_paused(hooks, conn, 1000),
        slots_allocated: 64,
    };
}

fn eval_sched_h2_case(case_id: i64) -> SchedulingState {
    var slots: silly::ThrottleSlot[2] = [silly::ThrottleSlot {
    }; 2];
    var hooks = silly::HookState {
        throttle_h2: slots,
        ..
    };
    let k1 = silly::H2StreamKey {
        slot: 0,
        stream_id: 1,
        connection_slot: 0,
        connection_generation: 5,
        slot_generation: 1,
    };
    let k3 = silly::H2StreamKey {
        slot: 1,
        stream_id: 3,
        connection_slot: 0,
        connection_generation: 5,
        slot_generation: 1,
    };
    var req1 = silly::H2RequestSlot {
        response_count: 8192,
        response_sent: 0,
        header_sent: 0,
        header_started: true,
        ..
    };
    var req3 = silly::H2RequestSlot {
        response_count: 8192,
        response_sent: 0,
        header_sent: 0,
        header_started: true,
        ..
    };
    silly::throttle_slot_arm(hooks.throttle_h2[0], 10000, 1000, 5, 1);
    silly::h2_throttle_consume(hooks.throttle_h2, k1, 1000);
    if case_id == 4 {
        var iso = !silly::h2_throttle_stream_can_send(hooks.throttle_h2, k1, req1, 1000)
            && silly::h2_throttle_stream_can_send(hooks.throttle_h2, k3, req3, 1000);
        if ACTIVE_FAULT == 7 {
            iso = false;
        }
        return SchedulingState {
            enabled: true,
            disjoint: true,
            isolated: iso,
            slots_allocated: 128,
        };
    }
    if case_id == 5 {
        return SchedulingState {
            enabled: true,
            disjoint: true,
            isolated: silly::h2_throttle_stream_can_send(hooks.throttle_h2, k1, req1, 1050),
            slots_allocated: 128,
        };
    }
    silly::h2_release_throttle(hooks, 0);
    return SchedulingState {
        enabled: true,
        disjoint: true,
        isolated: !hooks.throttle_h2[0].active,
        slots_allocated: 128,
    };
}

fn eval_sched_case(case_id: i64) -> SchedulingState {
    if case_id == 0 || case_id == 1 || case_id == 7 {
        return eval_sched_router_case(case_id);
    }
    if case_id == 2 || case_id == 3 {
        return eval_sched_h1_case(case_id);
    }
    return eval_sched_h2_case(case_id);
}
