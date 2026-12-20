import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_eq_i64(actual: i64, expected: i64, msg: const u8[:]) {
    if actual != expected {
        exit(1);
    }
}

fn assert_true(cond: bool, msg: const u8[:]) {
    if !cond {
        exit(1);
    }
}

fn make_pri(u: i64, inc: bool) -> http3_wire::H3Priority {
    return http3_wire::H3Priority {
        urgency: u,
        incremental: inc,
    };
}

fn test_urgency_preemption() {
    var sched = http3::H3PriorityScheduler {
    };
    assert_eq_i64(sched.entries.len, 0, "lazy init entries");
    assert_eq_i64(sched.staged.len, 0, "lazy init staged");

    var u: i64 = 7;
    while u >= 0 {
        http3::h3_sched_enqueue(sched, 100 + u, make_pri(u, false));
        u = u - 1;
    }

    var expected_u: i64 = 0;
    while expected_u < 8 {
        let picked = http3::h3_sched_pick_next(sched);
        assert_eq_i64(picked, 100 + expected_u, "strict urgency order");
        http3::h3_sched_on_written(sched, picked, 100, true);
        expected_u = expected_u + 1;
    }
    assert_eq_i64(http3::h3_sched_pick_next(sched), -1, "empty after all finished");
}

fn test_non_inc_fifo_and_inc_rr_fairness() {
    var sched = http3::H3PriorityScheduler {
    };
    http3::h3_sched_enqueue(sched, 10, make_pri(3, false));
    http3::h3_sched_enqueue(sched, 20, make_pri(3, false));
    http3::h3_sched_enqueue(sched, 30, make_pri(3, true));
    http3::h3_sched_enqueue(sched, 40, make_pri(3, true));
    http3::h3_sched_enqueue(sched, 50, make_pri(3, true));

    // Non-incremental precedes incremental at same urgency, and runs strict FIFO.
    assert_eq_i64(http3::h3_sched_pick_next(sched), 10, "non-inc A first");
    http3::h3_sched_on_written(sched, 10, 8192, false);
    assert_eq_i64(http3::h3_sched_pick_next(sched), 10, "non-inc A stays first until finished");
    http3::h3_sched_on_written(sched, 10, 100, true);

    assert_eq_i64(http3::h3_sched_pick_next(sched), 20, "non-inc B next");
    http3::h3_sched_on_written(sched, 20, 100, true);

    // Now 3 incremental streams at u=3 should alternate fairly over 99 quantum ticks (33 each).
    var c30: i64 = 0;
    var c40: i64 = 0;
    var c50: i64 = 0;
    var turn: i64 = 0;
    while turn < 99 {
        let s = http3::h3_sched_pick_next(sched);
        if s == 30 {
            c30 = c30 + 1;
        } else if s == 40 {
            c40 = c40 + 1;
        } else if s == 50 {
            c50 = c50 + 1;
        } else {
            assert_true(false, "unexpected stream id");
        }
        http3::h3_sched_on_written(sched, s, http3::H3_SCHED_QUANTUM, false);
        turn = turn + 1;
    }
    assert_eq_i64(c30, 33, "fairness c30");
    assert_eq_i64(c40, 33, "fairness c40");
    assert_eq_i64(c50, 33, "fairness c50");
}

fn test_dynamic_reprioritization_and_staged() {
    var sched = http3::H3PriorityScheduler {
    };
    // Pre-HEADERS staged PRIORITY_UPDATE for stream 4 overrides HEADERS priority.
    http3::h3_sched_update_priority(sched, 4, make_pri(1, false));
    http3::h3_sched_enqueue(sched, 8, make_pri(2, false));
    http3::h3_sched_enqueue(sched, 4, make_pri(6, true));
    assert_eq_i64(http3::h3_sched_pick_next(sched), 4, "staged u=1 beats u=2");

    // Demote active stream 4 from u=1 to u=7; stream 8 (u=2) now wins.
    http3::h3_sched_update_priority(sched, 4, make_pri(7, false));
    assert_eq_i64(http3::h3_sched_pick_next(sched), 8, "demoted 4 loses to 8");

    // Promote stream 4 to u=0; stream 4 wins again.
    http3::h3_sched_update_priority(sched, 4, make_pri(0, false));
    assert_eq_i64(http3::h3_sched_pick_next(sched), 4, "promoted 4 beats 8");
}

fn test_staged_cap_and_remove() {
    var sched = http3::H3PriorityScheduler {
    };
    var i: i64 = 0;
    while i < 150 {
        http3::h3_sched_update_priority(sched, 1000 + i, make_pri(2, false));
        i = i + 1;
    }
    assert_true(sched.staged.len <= http3::H3_MAX_STREAMS, "staged bounded by H3_MAX_STREAMS");

    http3::h3_sched_enqueue(sched, 42, make_pri(3, false));
    assert_eq_i64(sched.active_count, 1, "active_count 1");
    http3::h3_sched_remove(sched, 42);
    assert_eq_i64(sched.active_count, 0, "active_count 0 after remove");
    assert_eq_i64(http3::h3_sched_pick_next(sched), -1, "nothing picked after remove");

    let cfg = http3::default_http3_listener_config();
    assert_eq_i64(cfg.qpack_encoder_table_capacity, 4096, "default encoder cap");
    assert_eq_i64(cfg.qpack_decoder_table_capacity, 4096, "default decoder cap");
    assert_eq_i64(cfg.qpack_blocked_streams, 16, "default blocked streams");
}

fn main() {
    test_urgency_preemption();
    test_non_inc_fifo_and_inc_rr_fairness();
    test_dynamic_reprioritization_and_staged();
    test_staged_cap_and_remove();
}
