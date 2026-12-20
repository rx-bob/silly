namespace http3_priority_subject;

import silly from "../../../../";

import os;
import std;

struct PriorityProjection {
    s0_active: bool,
    s0_urgency: i64,
    s0_inc: bool,
    s4_active: bool,
    s4_urgency: i64,
    s4_inc: bool,
    staged_s8_set: bool,
    staged_s8_urgency: i64,
    staged_s8_inc: bool,
    s8_active: bool,
    s8_urgency: i64,
    s8_inc: bool,
    picked: i64,
    last_urgency: i64,
    last_inc: bool,
    last_error: i64,
    rr_turn: i64,
}

fn snapshot_priority(p: PriorityProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"s0_active\":", p.s0_active,
        ",\"s0_urgency\":", p.s0_urgency,
        ",\"s0_inc\":", p.s0_inc,
        ",\"s4_active\":", p.s4_active,
        ",\"s4_urgency\":", p.s4_urgency,
        ",\"s4_inc\":", p.s4_inc,
        ",\"staged_s8_set\":", p.staged_s8_set,
        ",\"staged_s8_urgency\":", p.staged_s8_urgency,
        ",\"staged_s8_inc\":", p.staged_s8_inc,
        ",\"s8_active\":", p.s8_active,
        ",\"s8_urgency\":", p.s8_urgency,
        ",\"s8_inc\":", p.s8_inc,
        ",\"picked\":", p.picked,
        ",\"last_urgency\":", p.last_urgency,
        ",\"last_inc\":", p.last_inc,
        ",\"last_error\":", p.last_error,
        ",\"rr_turn\":", p.rr_turn, "}}",
    );
}

fn emit_obs(out: u8[>..]&, step: i64, label: const u8[:], action: const u8[:], payload: u8[>..]) {
    let _ = step;
    let line = str(label, "\t", action, "\t", payload, "\n");
    for b in line {
        out.push(b);
    }
}

fn run_trace(out: u8[>..]&) {
    var p = PriorityProjection {
        s0_active: false,
        s0_urgency: 3,
        s0_inc: false,
        s4_active: false,
        s4_urgency: 3,
        s4_inc: false,
        staged_s8_set: false,
        staged_s8_urgency: 3,
        staged_s8_inc: false,
        s8_active: false,
        s8_urgency: 3,
        s8_inc: false,
        picked: 999,
        last_urgency: 3,
        last_inc: false,
        last_error: 0,
        rr_turn: 0,
    };
    var step = 0;
    emit_obs(out, step, "init", "[]", snapshot_priority(p));
    step = step + 1;

    let def_pri = http3_wire::h3_parse_priority_field("");
    p.last_urgency = def_pri.urgency;
    p.last_inc = def_pri.incremental;
    emit_obs(
        out,
        step,
        "parse_priority",
        "{\"name\":\"parse_priority\",\"args\":[true,3,false]}",
        snapshot_priority(p),
    );
    step = step + 1;

    var sched1 = http3::H3PriorityScheduler {
    };
    http3::h3_sched_enqueue(sched1, 0, http3_wire::H3Priority {
        urgency: 5,
        incremental: false
    });
    http3::h3_sched_enqueue(sched1, 4, http3_wire::H3Priority {
        urgency: 1,
        incremental: false
    });
    p.s0_active = true;
    p.s0_urgency = 5;
    p.s0_inc = false;
    p.s4_active = true;
    p.s4_urgency = 1;
    p.s4_inc = false;
    emit_obs(out, step, "enqueue_pair", "{\"name\":\"enqueue_pair\",\"args\":[5,false,1,false]}", snapshot_priority(p));
    step = step + 1;
    p.picked = http3::h3_sched_pick_next(sched1);
    emit_obs(out, step, "pick_next", "{\"name\":\"pick_next\",\"args\":[]}", snapshot_priority(p));
    step = step + 1;
    step = run_trace_fifo(out, p, step);
    run_trace_part2(out, p, step);
}

fn run_trace_fifo(out: u8[>..]&, p: PriorityProjection&, step_in: i64) -> i64 {
    var step = step_in;
    var sched2 = http3::H3PriorityScheduler {
    };
    http3::h3_sched_enqueue(sched2, 0, http3_wire::H3Priority {
        urgency: 3,
        incremental: false
    });
    http3::h3_sched_enqueue(sched2, 4, http3_wire::H3Priority {
        urgency: 3,
        incremental: false
    });
    http3::h3_sched_on_written(sched2, 0, 4096, false);
    p.s0_urgency = 3;
    p.s0_inc = false;
    p.s4_urgency = 3;
    p.s4_inc = false;
    p.rr_turn = 0;
    emit_obs(out, step, "enqueue_pair", "{\"name\":\"enqueue_pair\",\"args\":[3,false,3,false]}", snapshot_priority(p));
    step = step + 1;
    p.picked = http3::h3_sched_pick_next(sched2);
    emit_obs(out, step, "pick_next", "{\"name\":\"pick_next\",\"args\":[]}", snapshot_priority(p));
    step = step + 1;
    http3::h3_sched_on_written(sched2, 0, 4096, false);
    p.picked = http3::h3_sched_pick_next(sched2);
    emit_obs(out, step, "on_written", "{\"name\":\"on_written\",\"args\":[0,true]}", snapshot_priority(p));
    step = step + 1;
    return step;
}

fn run_trace_part2(out: u8[>..]&, p: PriorityProjection&, step_in: i64) {
    var step = step_in;
    var sched3 = http3::H3PriorityScheduler {
    };
    http3::h3_sched_enqueue(sched3, 0, http3_wire::H3Priority {
        urgency: 3,
        incremental: true
    });
    http3::h3_sched_enqueue(sched3, 4, http3_wire::H3Priority {
        urgency: 3,
        incremental: true
    });
    http3::h3_sched_on_written(sched3, 0, 4096, false);
    p.s0_inc = true;
    p.s4_inc = true;
    p.rr_turn = 0;
    emit_obs(out, step, "enqueue_pair", "{\"name\":\"enqueue_pair\",\"args\":[3,true,3,true]}", snapshot_priority(p));
    step = step + 1;
    p.rr_turn = 1;
    p.picked = http3::h3_sched_pick_next(sched3);
    emit_obs(out, step, "on_written_inc", "{\"name\":\"on_written\",\"args\":[0,true]}", snapshot_priority(p));
    step = step + 1;

    // 5. PRIORITY_UPDATE reorders active stream
    http3::h3_sched_update_priority(sched3, 0, http3_wire::H3Priority {
        urgency: 1,
        incremental: false
    });
    p.s0_urgency = 1;
    p.s0_inc = false;
    p.picked = http3::h3_sched_pick_next(sched3);
    emit_obs(out, step, "update_priority", "{\"name\":\"update_priority\",\"args\":[0,1,false]}", snapshot_priority(p));
    step = step + 1;

    // 6. Pre-headers PRIORITY_UPDATE is staged and retained on enqueue
    http3::h3_sched_stage_priority(sched3, 8, http3_wire::H3Priority {
        urgency: 1,
        incremental: true
    });
    p.staged_s8_set = true;
    p.staged_s8_urgency = 1;
    p.staged_s8_inc = true;
    emit_obs(out, step, "update_priority", "{\"name\":\"update_priority\",\"args\":[8,1,true]}", snapshot_priority(p));
    step = step + 1;

    http3::h3_sched_enqueue(sched3, 8, http3_wire::H3Priority {
        urgency: 3,
        incremental: false
    });
    let idx8 = http3::h3_sched_find_entry(sched3, 8);
    p.s8_active = idx8 >= 0;
    if idx8 >= 0 {
        p.s8_urgency = sched3.entries[idx8].urgency;
        p.s8_inc = sched3.entries[idx8].incremental;
    }
    p.staged_s8_set = false;
    emit_obs(out, step, "enqueue_s8", "{\"name\":\"enqueue_s8\",\"args\":[3,false]}", snapshot_priority(p));
    step = step + 1;

    let bad_upd = http3_wire::h3_decode_priority_update([1]);
    p.last_error = bad_upd.error_code as i64;
    emit_obs(
        out,
        step,
        "decode_priority_update",
        "{\"name\":\"decode_priority_update\",\"args\":[1]}",
        snapshot_priority(p),
    );
}

fn generate_observations() -> u8[>..] {
    var out: u8[>..] = [];
    run_trace(out);
    return out;
}
