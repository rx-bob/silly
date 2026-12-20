import cli from "../../../cmd/silly-server";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.descriptor_budget;

fn budget_tests() {
    let executor = standalone::standalone_executor_options();
    assert(standalone::descriptor_budget(1, 8, 1, false, executor).additional == 32);
    assert(standalone::descriptor_budget(1, 8, 1, false, executor, 3).additional == 35);
    assert(standalone::descriptor_budget(1, 8, 1, false, executor, 5).additional == 37);
    assert(!standalone::descriptor_budget(1, 8, 1, false, executor, -1).valid);
    assert(!standalone::descriptor_budget(1, 8, 1, false, executor, 2147483648).valid);
    assert(standalone::descriptor_budget(1, 16, 1, false, executor).additional == 40);
    assert(standalone::descriptor_budget(1, 8, 2, false, executor).additional == 33);
    assert(standalone::descriptor_budget(1, 8, 4, false, executor).additional == 35);
    assert(standalone::descriptor_budget(1, 8, 1, true, executor).additional == 33);
    assert(standalone::descriptor_budget(33, 8, 1, false, executor).additional == 64);
    let alternate = silly::FileExecutorOptions {
        workers: 4,
        capacity: 20,
        ..
    };
    assert(standalone::descriptor_budget(1, 8, 1, false, alternate).additional == 42);
    let maximum_roots = standalone::DESCRIPTOR_DOMAIN - 31;
    assert(standalone::descriptor_budget(maximum_roots, 8, 1, false, executor).valid);
    assert(!standalone::descriptor_budget(maximum_roots + 1, 8, 1, false, executor).valid);
    assert(!standalone::descriptor_budget(-1, 8, 1, false, executor).valid);
    assert(!standalone::descriptor_budget(0x7fffffffffffffff, 8, 1, false, executor).valid);
    assert(!standalone::descriptor_budget(1, 1024, 1, false, executor).valid);
    assert(!standalone::descriptor_budget(1, 8, 5, false, executor).valid);
    assert(standalone::listener_budget(false, true, "127.0.0.1") == 1);
    assert(standalone::listener_budget(false, true, "::1") == 1);
    assert(standalone::listener_budget(false, false, "") == 2);
    assert(standalone::listener_budget(false, true, "localhost") == 4);
    assert(standalone::listener_budget(true, false, "") == 1);
    let base_budget = standalone::descriptor_budget(1, 8, 1, false, executor, 0, 0).additional;
    assert(base_budget == 32);
    assert(standalone::descriptor_budget(1, 8, 1, false, executor, 0, 3).additional == base_budget + 3);
    assert(standalone::descriptor_budget(1, 8, 1, false, executor, 0, 5).additional == base_budget + 5);
}

struct DecisionCase {
    soft: u64 = 16,
    hard: u64 = 100,
    unlimited: bool = false,
    soft_unlimited: bool = false,
    sparse: bool = false,
    failure: i64 = 0,
    expected: standalone::DescriptorStage = standalone::DescriptorStage.Ready,
    target: i64 = 35,
    sets: i64 = 1,
    reads: i64 = 2,
}

fn decision_case(spec: DecisionCase) {
    var read_count = 0;
    var set_count = 0;
    var effective = spec.soft;
    fn get_limits() -> standalone::DescriptorLimits {
        read_count += 1;
        var error = 0;
        if spec.failure == 1 || (spec.failure == 4 && read_count == 2) {
            error = 5;
        }
        var hard = spec.hard;
        if spec.failure == 6 && read_count == 2 {
            hard -= 1;
        }
        return standalone::DescriptorLimits {
            soft: effective,
            hard: hard,
            hard_unlimited: spec.unlimited,
            soft_unlimited: spec.soft_unlimited,
            error: error,
            ..
        };
    }

    fn slot(fd: i32) -> i64 {
        if spec.failure == 2 {
            return -5;
        }
        if fd < 3 || (spec.sparse && (fd == 8 || fd == 1000)) {
            return 1;
        }
        return 0;
    }

    fn raise_limit(value: u64, max: u64) -> i64 {
        set_count += 1;
        assert(value == (spec.target as u64));
        assert(max == spec.hard);
        if spec.failure == 3 {
            return 1;
        }
        if spec.failure != 5 {
            effective = value;
        }
        return 0;
    }
    let budget = standalone::descriptor_budget(1, 8, 1, false, standalone::standalone_executor_options());
    let actual = standalone::confirm_descriptor_budget(budget, get_limits, slot, raise_limit);
    assert(actual.stage == spec.expected);
    assert(actual.required == spec.target);
    assert(set_count == spec.sets);
    assert(read_count == spec.reads);
}

fn ordinary_cases() -> DecisionCase[] {
    return [
        DecisionCase {
            soft: 35,
            hard: 35,
            sets: 0,
            reads: 1,
            ..
        },
        DecisionCase {
            soft: 34,
            hard: 35,
            ..
        },
        DecisionCase {
            soft: 34,
            hard: 34,
            expected: standalone::DescriptorStage.Hard,
            sets: 0,
            reads: 1,
            ..
        },
        DecisionCase {
            sparse: true,
            target: 36,
            ..
        },
        DecisionCase {
            hard: 0xffffffffffffffff,
            unlimited: true,
            ..
        },
        DecisionCase {
            soft: 0xffffffffffffffff,
            hard: 0xffffffffffffffff,
            unlimited: true,
            soft_unlimited: true,
            sets: 0,
            reads: 1,
            ..
        },
    ];
}

fn failure_cases() -> DecisionCase[] {
    return [
        DecisionCase {
            failure: 1,
            expected: standalone::DescriptorStage.Query,
            target: 0,
            sets: 0,
            reads: 1,
            ..
        },
        DecisionCase {
            failure: 2,
            expected: standalone::DescriptorStage.Inventory,
            target: 0,
            sets: 0,
            reads: 1,
            ..
        },
        DecisionCase {
            failure: 3,
            expected: standalone::DescriptorStage.Raise,
            reads: 1,
            ..
        },
        DecisionCase {
            failure: 4,
            expected: standalone::DescriptorStage.Verify,
            ..
        },
        DecisionCase {
            failure: 5,
            expected: standalone::DescriptorStage.Verify,
            ..
        },
        DecisionCase {
            failure: 6,
            expected: standalone::DescriptorStage.Verify,
            ..
        },
    ];
}

fn domain_exhausted() {
    var probes = 0;
    fn unlimited() -> standalone::DescriptorLimits {
        return standalone::DescriptorLimits {
            hard_unlimited: true,
            ..
        };
    }

    fn slot(fd: i32) -> i64 {
        assert(fd == 0);
        probes += 1;
        return 1;
    }

    fn unexpected_set(soft: u64, hard: u64) -> i64 {
        assert(false);
        return 1;
    }
    let budget = standalone::DescriptorBudget {
        valid: true,
        additional: standalone::DESCRIPTOR_DOMAIN,
    };
    let result = standalone::confirm_descriptor_budget(budget, unlimited, slot, unexpected_set);
    assert(result.stage == standalone::DescriptorStage.Domain);
    assert(result.required == standalone::DESCRIPTOR_DOMAIN + 1);
    assert(probes == 1);
}

fn::main() {
    budget_tests();
    domain_exhausted();
    for spec in ordinary_cases() {
        decision_case(spec);
    }
    for spec in failure_cases() {
        decision_case(spec);
    }
    print("descriptor budget tests passed");
}
