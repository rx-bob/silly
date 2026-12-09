namespace silly_client;

import std;

struct PoolCursor {
    member: i64 = 0,
    remaining: i64 = 0,
}

struct PoolSelection {
    member: i64 = -1,
    cursor: PoolCursor = PoolCursor {
    },
}

fn pool_tried(mask: u64, member: i64) -> bool {
    return (mask & (1 as u64 << member)) != 0;
}

fn pool_least(weights: const i64[:], leases: const i64[:], tried: u64) -> i64 {
    var best: i64 = -1;
    for index in weights.len {
        if pool_tried(tried, index) {
            continue;
        }
        if best < 0 || leases[index] * weights[best] < leases[best] * weights[index] {
            best = index;
        }
    }
    return best;
}

fn pool_round_robin(weights: const i64[:], tried: u64, cursor: PoolCursor) -> PoolSelection {
    var member = cursor.member;
    var remaining = cursor.remaining;
    for visit in weights.len {
        if !pool_tried(tried, member) {
            if remaining == 0 {
                remaining = weights[member];
            }
            remaining -= 1;
            let next_member = if remaining == 0 {
                (member + 1) % weights.len
            } else {
                member
            };
            return PoolSelection {
                member: member,
                cursor: PoolCursor {
                    member: next_member,
                    remaining: remaining
                }
            };
        }
        member = (member + 1) % weights.len;
        remaining = 0;
    }
    return PoolSelection {
        cursor: cursor
    };
}

fn pool_choose(mode: i64, weights: const i64[:], leases: const i64[:], tried: u64,
    cursor: PoolCursor) -> PoolSelection {
    if weights.len == 0 || weights.len > 64 || weights.len != leases.len
        || cursor.member < 0 || cursor.member >= weights.len {
        return PoolSelection {
            cursor: cursor
        };
    }
    if mode == 1 {
        return PoolSelection {
            member: pool_least(weights, leases, tried),
            cursor: cursor
        };
    }
    return pool_round_robin(weights, tried, cursor);
}

extern fn silly_client_pool_selection(epoch: i64, fields: i64[:], weights: i64[:],
    leases: i64[:], tried: u64[:]) -> i64;

extern fn silly_client_pool_selected(epoch: i64, token: i64, fields: const i64[:]) -> i64;

fn service_pool_selection(epoch: i64) {
    var fields: i64[5] = [0; 5];
    var weights: i64[64] = [0; 64];
    var leases: i64[64] = [0; 64];
    var tried: u64[1] = [0];
    for visit in 64 {
        let token = silly_client_pool_selection(epoch, fields, weights, leases, tried);
        if token <= 0 || fields[1] < 1 || fields[1] > 64 {
            return;
        }
        let choice = pool_choose(fields[0], weights[..fields[1]], leases[..fields[1]], tried[0],
            PoolCursor {
                member: fields[2],
                remaining: fields[3]
            });
        let reply: i64[4] = [fields[4], choice.member, choice.cursor.member, choice.cursor.remaining];
        if silly_client_pool_selected(epoch, token, reply) < 0 {
            return;
        }
    }
}
