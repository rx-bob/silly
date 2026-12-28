namespace standalone;

import silly from "../..";

import std;

const DESCRIPTOR_DOMAIN = 2147483648;
const ACME_CHALLENGE_CONNECTIONS = 16;

enum DescriptorStage {
    Ready,
    Budget,
    Query,
    Inventory,
    Hard,
    Domain,
    Raise,
    Verify,
}

struct DescriptorBudget {
    valid: bool = false,
    additional: i64 = 0,
}

struct DescriptorLimits {
    soft: u64 = 0,
    hard: u64 = 0,
    soft_unlimited: bool = false,
    hard_unlimited: bool = false,
    error: i64 = 0,
}

struct DescriptorDecision {
    stage: DescriptorStage = DescriptorStage.Budget,
    additional: i64 = 0,
    required: i64 = 0,
    limits: DescriptorLimits = DescriptorLimits {
    },
    known: bool = false,
    error: i64 = 0,
}

extern fn silly_descriptor_get(output: u64[:]) -> i64;

extern fn silly_descriptor_set(soft: u64, hard: u64) -> i64;

extern fn silly_descriptor_slot(fd: i32) -> i64;

fn standalone_executor_options() -> silly::FileExecutorOptions {
    return silly::FileExecutorOptions {
    };
}

fn fastcgi_descriptor_count(endpoints: i64, spawns: i64 = 0) -> i64 {
    var total: i64 = 0;
    if endpoints > 0 {
        total += endpoints;
    }
    if spawns > 0 {
        total += 3;
    }
    return total;
}

fn listener_budget(unix: bool, has_address: bool, address: const u8[:]) -> i64 {
    if unix || (has_address && silly_transport::valid_numeric_address(address)) {
        return 1;
    }
    if !has_address {
        return 2;
    }
    return silly_transport::ENDPOINT_MAX;
}

fn descriptor_budget(
    roots: i64,
    connections: i64,
    listeners: i64,
    unix: bool,
    executor: silly::FileExecutorOptions,
    extra: i64 = 0,
) -> DescriptorBudget {
    if !silly::stream_poll_capacity_valid(connections, listeners)
        || roots < 0 || extra < 0 || executor.capacity <= 0 || executor.workers <= 0 {
            return DescriptorBudget {
            };
    }
    var total: i64 = 0;
    var parent = 0;
    if unix {
        parent = 1;
    }
    let terms: i64[8] = [roots, connections, listeners, parent, 4, executor.capacity,
        2 * (executor.workers as i64), extra];
    for term in terms {
        if term > DESCRIPTOR_DOMAIN - total {
            return DescriptorBudget {
            };
        }
        total += term;
    }
    return DescriptorBudget {
        valid: true,
        additional: total,
    };
}

fn descriptor_limits() -> DescriptorLimits {
    var raw: u64[4] = [0; 4];
    let error = silly_descriptor_get(raw);
    return DescriptorLimits {
        soft: raw[0],
        hard: raw[1],
        soft_unlimited: raw[2] == 1,
        hard_unlimited: raw[3] == 1,
        error: error,
    };
}

fn covers_limit(value: u64, unlimited: bool, target: i64) -> bool {
    return unlimited || value >= (target as u64);
}

fn confirm_descriptor_budget<Get, Slot, Set>(budget: DescriptorBudget) -> DescriptorDecision {
    var decision = DescriptorDecision {
        additional: budget.additional,
        ..
    };
    if !budget.valid || budget.additional <= 0 || budget.additional > DESCRIPTOR_DOMAIN {
        return decision;
    }
    decision.stage = DescriptorStage.Query;
    decision.limits = Get();
    decision.error = decision.limits.error;
    if decision.error != 0 {
        return decision;
    }
    decision.known = true;
    var bound: i64 = DESCRIPTOR_DOMAIN;
    if !decision.limits.hard_unlimited && decision.limits.hard < (bound as u64) {
        bound = decision.limits.hard as i64;
    }
    var vacant = 0;
    var target = 0;
    decision.stage = DescriptorStage.Inventory;
    while target < bound && vacant < budget.additional {
        let slot = Slot(target as i32);
        if slot < 0 {
            decision.error = -slot;
            return decision;
        }
        if slot == 0 {
            vacant += 1;
        }
        target += 1;
        let occupied = target - vacant;
        if budget.additional > DESCRIPTOR_DOMAIN - occupied {
            decision.required = budget.additional + occupied;
            decision.stage = DescriptorStage.Domain;
            return decision;
        }
    }
    decision.required = target + budget.additional - vacant;
    if vacant != budget.additional {
        decision.stage = DescriptorStage.Hard;
        return decision;
    }
    if covers_limit(decision.limits.soft, decision.limits.soft_unlimited, target) {
        decision.stage = DescriptorStage.Ready;
        return decision;
    }
    decision.stage = DescriptorStage.Raise;
    decision.error = Set(target as u64, decision.limits.hard);
    if decision.error != 0 {
        return decision;
    }
    decision.stage = DescriptorStage.Verify;
    let original = decision.limits;
    let confirmed = Get();
    decision.error = confirmed.error;
    if decision.error != 0 {
        return decision;
    }
    decision.limits = confirmed;
    if confirmed.hard != original.hard || confirmed.hard_unlimited != original.hard_unlimited
        || !covers_limit(confirmed.hard, confirmed.hard_unlimited, target)
        || !covers_limit(confirmed.soft, confirmed.soft_unlimited, target) {
            return decision;
    }
    decision.stage = DescriptorStage.Ready;
    return decision;
}

fn descriptor_startup_allowed(decision: DescriptorDecision) -> bool {
    return decision.stage == DescriptorStage.Ready;
}

fn live_descriptor_budget(budget: DescriptorBudget) -> DescriptorDecision {
    return confirm_descriptor_budget(budget, descriptor_limits, silly_descriptor_slot, silly_descriptor_set);
}

fn descriptor_limit_text(value: u64, unlimited: bool) -> u8[] {
    if unlimited {
        return str("unlimited");
    }
    return str(value);
}

fn descriptor_stage_text(stage: DescriptorStage) -> const u8[:] {
    return match stage {
        Budget => "invalid descriptor budget",
        Query => "limit query failed",
        Inventory => "descriptor inventory failed",
        Hard => "insufficient hard limit",
        Domain => "descriptor number domain exhausted",
        Raise => "soft limit raise failed",
        Verify => "limit confirmation failed",
        Ready => "ready",
    };
}

// The reporter retains one socket endpoint and a two-descriptor scratch pipe.
// PID publication retains a directory and one locked inode.
// Startup-only peer, descriptor inventory and stale inode overlaps fit within the reserved runtime
// executor, connection and coordinator capacity before those owners exist.
fn process_descriptor_count(pid: bool) -> i64 {
    return if pid {
        5
    } else {
        3
    };
}

// Master admission does not reserve connections or file executor slots.
// Count listeners, optional PID/Unix ownership, one active control, socketpair,
// duplicated spawn inputs, and daemon startup even if already inherited.
fn master_descriptor_budget(listeners: i64, unix: bool, pid: bool, challenge: i64 = 0,
    tickets: bool = false) -> DescriptorBudget {
        if listeners < 1 || listeners > silly_transport::ENDPOINT_MAX
            || challenge < 0 || challenge > silly_transport::ENDPOINT_MAX {
                return DescriptorBudget {
                };
        }
        let ownership = (if unix {
            1
        } else {
            0
        }) + (if pid {
            3
        } else {
            0
        });
        let ticket_descriptors = if tickets {
            2
        } else {
            0
        };
        let master = 2 * listeners + ownership + 5 + ticket_descriptors;
        let additional = if challenge > 0 {
            max(max(master + 3, listeners + 2 * challenge + ownership + 5),
                challenge + 1 + acme_challenge_descriptor_budget().additional)
        } else {
            master
        };
        return DescriptorBudget {
            valid: true,
            additional: additional,
        };
    }

fn acme_challenge_descriptor_budget() -> DescriptorBudget {
    return DescriptorBudget {
        valid: true,
        additional: ACME_CHALLENGE_CONNECTIONS + 2,
    };
}

fn managed_worker_descriptor_budget(budget: DescriptorBudget, listeners: i64, unix: bool,
    pid: bool, ticket: bool = false) -> DescriptorBudget {
        if !budget.valid {
            return budget;
        }
        let parent = if unix {
            1
        } else {
            0
        };
        let pid_lease = if pid {
            2
        } else {
            0
        };
        let ticket_inherited = if ticket {
            1
        } else {
            0
        };
        return DescriptorBudget {
            valid: true,
            additional: budget.additional - listeners - parent - pid_lease - 4 - ticket_inherited,
        };
    }

fn ticket_candidate_descriptor_budget(listeners: i64) -> DescriptorBudget {
    if listeners < 1 || listeners > silly_transport::ENDPOINT_MAX {
        return DescriptorBudget {
        };
    }
    return DescriptorBudget {
        valid: true,
        additional: listeners + 5,
    };
}

fn ocsp_descriptor_count(eligible: i64, cap: i64) -> i64 {
    if eligible <= 0 || cap <= 0 {
        return 0;
    }
    return min(eligible, cap) + 5;
}

fn ocsp_candidate_descriptor_budget(listeners: i64) -> DescriptorBudget {
    if listeners <= 0 || listeners > silly_transport::ENDPOINT_MAX {
        return DescriptorBudget {
        };
    }
    return DescriptorBudget {
        valid: true,
        additional: listeners + 7
    };
}
