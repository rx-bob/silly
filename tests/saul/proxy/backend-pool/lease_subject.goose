namespace backend_pool_subject;

import client from "../../../../packages/client";
import silly from "../../../..";

import std;

struct LeaseSlotObservation {
    member: i64 = 0,
    mask: i64 = 0,
    dials: i64 = 0,
    grants: i64 = 0,
    terminal: i64 = 0,
}

struct LeaseObservation {
    counts: i64[3] = [0, 0, 0],
    slots: LeaseSlotObservation[2] = [LeaseSlotObservation {
        }; 2],
    accepted: bool = false,
}

enum LeaseAction {
    Reserve {
        member: i64,
        fresh: bool,
    },
    Grant,
    Finish {
        event: i64,
    },
    Recycle,
}

struct LeaseStep {
    label: const u8[:],
    slot: i64,
    action: LeaseAction,
}

fn lease_action_json(step: LeaseStep) -> u8[>..] {
    return match step.action {
        Reserve value => str("{\"name\":\"reserve\",\"args\":[", step.slot, ",", value.member, ",", value.fresh, "]}"),
        Grant => str("{\"name\":\"grant\",\"args\":[", step.slot, "]}"),
        Finish value => str("{\"name\":\"finish\",\"args\":[", step.slot, ",", value.event, "]}"),
        Recycle => str("{\"name\":\"recycle\",\"args\":[", step.slot, "]}"),
    };
}

fn lease_projection_json(value: LeaseObservation) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"lease_a\":", value.counts[0],
        ",\"lease_b\":", value.counts[1], ",\"lease_c\":", value.counts[2],
        ",\"member0\":", value.slots[0].member, ",\"member1\":", value.slots[1].member,
        ",\"mask0\":", value.slots[0].mask, ",\"mask1\":", value.slots[1].mask,
        ",\"dials0\":", value.slots[0].dials, ",\"dials1\":", value.slots[1].dials,
        ",\"grants0\":", value.slots[0].grants, ",\"grants1\":", value.slots[1].grants,
        ",\"terminal0\":", value.slots[0].terminal, ",\"terminal1\":", value.slots[1].terminal,
        ",\"accepted\":", value.accepted, "}}");
}

fn lease_row(output: u8[>..]&, label: u8[:], action: u8[:], value: LeaseObservation) {
    format(output, label, "\t", action, "\t", lease_projection_json(value), "\n");
}

fn lease_steps_0() -> LeaseStep[6] {
    return [
        LeaseStep {
            "reserve-first-fresh",
            0,
            LeaseAction.Reserve {
                member: 2,
                fresh: true,
            },
        },
        LeaseStep {
            "reserve-second-fresh",
            1,
            LeaseAction.Reserve {
                member: 2,
                fresh: true,
            },
        },
        LeaseStep {
            "duplicate-reservation",
            0,
            LeaseAction.Reserve {
                member: 1,
                fresh: true,
            },
        },
        LeaseStep {
            "grant-first",
            0,
            LeaseAction.Grant,
        },
        LeaseStep {
            "duplicate-grant",
            0,
            LeaseAction.Grant,
        },
        LeaseStep {
            "postgrant-failure",
            0,
            LeaseAction.Finish {
                event: 0,
            },
        },
    ];
}

fn lease_steps_1() -> LeaseStep[6] {
    return [
        LeaseStep {
            "selection-after-grant",
            0,
            LeaseAction.Reserve {
                member: 1,
                fresh: true,
            },
        },
        LeaseStep {
            "duplicate-terminal-release",
            0,
            LeaseAction.Finish {
                event: 2,
            },
        },
        LeaseStep {
            "pregrant-release",
            1,
            LeaseAction.Finish {
                event: 0,
            },
        },
        LeaseStep {
            "tried-member-rejected",
            1,
            LeaseAction.Reserve {
                member: 2,
                fresh: true,
            },
        },
        LeaseStep {
            "retry-distinct-member",
            1,
            LeaseAction.Reserve {
                member: 1,
                fresh: true,
            },
        },
        LeaseStep {
            "cancel-releases",
            1,
            LeaseAction.Finish {
                event: 3,
            },
        },
    ];
}

fn lease_steps_2() -> LeaseStep[6] {
    return [
        LeaseStep {
            "selection-after-cancel",
            1,
            LeaseAction.Reserve {
                member: 3,
                fresh: true,
            },
        },
        LeaseStep {
            "recycle-first",
            0,
            LeaseAction.Recycle,
        },
        LeaseStep {
            "reserve-idle",
            0,
            LeaseAction.Reserve {
                member: 3,
                fresh: false,
            },
        },
        LeaseStep {
            "stale-idle-release",
            0,
            LeaseAction.Finish {
                event: 0,
            },
        },
        LeaseStep {
            "fresh-after-stale",
            0,
            LeaseAction.Reserve {
                member: 3,
                fresh: true,
            },
        },
        LeaseStep {
            "grant-after-stale",
            0,
            LeaseAction.Grant,
        },
    ];
}

fn lease_steps_3() -> LeaseStep[4] {
    return [
        LeaseStep {
            "finish-success",
            0,
            LeaseAction.Finish {
                event: 1,
            },
        },
        LeaseStep {
            "recycle-second",
            1,
            LeaseAction.Recycle,
        },
        LeaseStep {
            "exhaustion-terminal",
            1,
            LeaseAction.Finish {
                event: 4,
            },
        },
        LeaseStep {
            "reserve-after-exhaustion",
            1,
            LeaseAction.Reserve {
                member: 1,
                fresh: true,
            },
        },
    ];
}

fn lease_steps() -> LeaseStep[>..] {
    var steps: LeaseStep[>..] = [];
    steps.append(lease_steps_0());
    steps.append(lease_steps_1());
    steps.append(lease_steps_2());
    steps.append(lease_steps_3());
    return steps;
}

extern fn silly_pool_replay_action(fields: i64[:], index: i64, action: i64, member: i64, argument: i64) -> i64;

fn lease_observation(fields: i64[:]) -> LeaseObservation {
    var result = LeaseObservation {
        counts: [fields[0], fields[1], fields[2]],
        accepted: fields[13] != 0,
    };
    for index in 2 {
        let offset = 3 + index * 5;
        result.slots[index] = LeaseSlotObservation {
            member: fields[offset],
            mask: fields[offset + 1],
            dials: fields[offset + 2],
            grants: fields[offset + 3],
            terminal: fields[offset + 4],
        };
    }
    return result;
}

fn apply_lease_step(fields: i64[:], step: LeaseStep) {
    let status = match step.action {
        Reserve value => silly_pool_replay_action(fields, step.slot, 0, value.member, if value.fresh {
                1
            } else {
                0
            }),
        Grant => silly_pool_replay_action(fields, step.slot, 1, 0, 0),
        Finish value => silly_pool_replay_action(fields, step.slot, 2, 0, value.event),
        Recycle => silly_pool_replay_action(fields, step.slot, 3, 0, 0),
    };
    assert(status == 0);
}

fn lease_trace() -> u8[>..] {
    var output: u8[>..] = [];
    var fields: i64[14] = [0; 14];
    lease_row(output, "init", "[]", lease_observation(fields));
    for step in lease_steps() {
        apply_lease_step(fields, step);
        lease_row(output, step.label, lease_action_json(step), lease_observation(fields));
    }
    return output;
}
