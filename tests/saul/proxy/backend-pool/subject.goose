namespace backend_pool_subject;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.pool_scheduler;

struct SelectorInput {
    mode: i64,
    count: i64,
    position: i64,
    mask: i64,
    leases: i64[3],
    idle: i64 = 0,
    valid: bool = false,
}

struct SelectorObservation {
    selected: i64 = 0,
    next_rr: i64 = 0,
    reused: bool = false,
}

fn rr_cursor(position: i64) -> silly_client::PoolCursor {
    if position == 1 {
        return silly_client::PoolCursor {
            member: 1
        };
    }
    if position == 2 {
        return silly_client::PoolCursor {
            member: 1,
            remaining: 1
        };
    }
    if position == 3 {
        return silly_client::PoolCursor {
            member: 2
        };
    }
    return silly_client::PoolCursor {
    };
}

fn rr_position(cursor: silly_client::PoolCursor) -> i64 {
    if cursor.member == 1 {
        return if cursor.remaining == 1 {
            2
        } else {
            1
        };
    }
    return if cursor.member == 2 {
        3
    } else {
        0
    };
}

extern fn silly_pool_replay_idle(mask: u64, member: i64, count: i64) -> i64;

fn observe_selector(input: SelectorInput) -> SelectorObservation {
    let weights: i64[3] = [1, 2, 1];
    if input.valid && silly_pool_replay_idle(input.mask as u64, input.idle, input.count) == 1 {
        return SelectorObservation {
            selected: input.idle,
            next_rr: input.position,
            reused: true,
        };
    }
    let choice = silly_client::pool_choose(input.mode, weights[..input.count], input.leases[..input.count],
        input.mask as u64, rr_cursor(input.position));
    return SelectorObservation {
        selected: choice.member + 1,
        next_rr: rr_position(choice.cursor),
    };
}

fn selector_row(output: u8[>..]&, label: u8[:], input: SelectorInput, observed: SelectorObservation) {
    format(output, label, "\t{\"name\":\"choose\",\"args\":[",
        input.mode, ",", input.count, ",", input.position, ",", input.mask, ",",
        input.leases[0], ",", input.leases[1], ",", input.leases[2], ",",
        input.idle, ",", input.valid,
        "]}\t{\"status\":\"accepted\",\"state\":{\"selected\":", observed.selected,
        ",\"next_rr\":", observed.next_rr, ",\"reused\":", observed.reused, "}}\n");
}

fn selector_case(output: u8[>..]&, label: u8[:], input: SelectorInput) {
    selector_row(output, label, input, observe_selector(input));
}

fn selector_matrix(output: u8[>..]&) {
    for count in 2..4 {
        let mask_count = if count == 2 {
            4
        } else {
            8
        };
        for position in count + 1 {
            for mask in mask_count {
                selector_case(output, "round-robin", SelectorInput {
                        mode: 0,
                        count: count,
                        position: position,
                        mask: mask,
                        leases: [0, 0, 0],
                    });
            }
        }
        for mask in mask_count {
            for a in 3 {
                for b in 3 {
                    for c in 3 {
                        if (count == 2 && c != 0) || a + b + c > 2 {
                            continue;
                        }
                        selector_case(output, "least-connections", SelectorInput {
                                mode: 1,
                                count: count,
                                position: 0,
                                mask: mask,
                                leases: [a, b, c],
                            });
                    }
                }
            }
        }
    }
}

fn selector_trace() -> u8[>..] {
    var output: u8[>..] = [];
    output.append("init\t[]\t{\"status\":\"accepted\",\"state\":{\"selected\":0,\"next_rr\":0,\"reused\":false}}\n");
    selector_case(output, "tried-member", SelectorInput {
            mode: 0,
            count: 2,
            position: 0,
            mask: 1,
            leases: [0, 0, 0],
        });
    selector_case(output, "weighted-tie", SelectorInput {
            mode: 1,
            count: 2,
            position: 0,
            mask: 0,
            leases: [1, 2, 0],
        });
    selector_case(output, "idle-bypass", SelectorInput {
            mode: 0,
            count: 2,
            position: 1,
            mask: 0,
            leases: [0, 0, 0],
            idle: 1,
            valid: true,
        });
    selector_case(output, "stale-idle", SelectorInput {
            mode: 0,
            count: 2,
            position: 1,
            mask: 0,
            leases: [0, 0, 0],
            idle: 1,
            valid: false,
        });
    selector_case(output, "tried-idle", SelectorInput {
            mode: 0,
            count: 2,
            position: 1,
            mask: 1,
            leases: [0, 0, 0],
            idle: 1,
            valid: true,
        });
    selector_matrix(output);
    return output;
}

fn check_round_robin_weight_limit() {
    let weights: i64[2] = [1, 256];
    let leases: i64[2] = [0, 0];
    var cursor = silly_client::PoolCursor {
    };
    for window in 2 {
        let first = silly_client::pool_choose(0, weights, leases, 0, cursor);
        assert(first.member == 0);
        cursor = first.cursor;
        for index in 256 {
            let choice = silly_client::pool_choose(0, weights, leases, 0, cursor);
            assert(choice.member == 1);
            cursor = choice.cursor;
        }
        assert(cursor.member == 0);
        assert(cursor.remaining == 0);
    }
}

fn check_member_limit() {
    let weights: i64[64] = [1; 64];
    let leases: i64[64] = [0; 64];
    let remaining = (1 as u64 << 63) - 1;
    for mode in 2 {
        let choice = silly_client::pool_choose(mode, weights, leases, remaining, silly_client::PoolCursor {
            });
        assert(choice.member == 63);
        let exhausted = silly_client::pool_choose(mode, weights, leases, remaining | (1 as u64 << 63), choice.cursor);
        assert(exhausted.member == -1);
    }
}
