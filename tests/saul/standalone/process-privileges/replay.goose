import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import observations from "../../observations";
import quic from "../../../../packages/quic";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.subject;

fn::main() {
    privilege_subject::check_gate_rejections();
    run_replay();
}

fn successful_cases() -> privilege_subject::Case[] {
    return [
        privilege_subject::Case {
            name: "success",
            ..
        },
        privilege_subject::Case {
            name: "check_only",
            check_only: true,
            ..
        },
        privilege_subject::Case {
            name: "same_user",
            drop_identity: false,
            ..
        },
        privilege_subject::Case {
            name: "retained",
            requested: true,
            ..
        },
        privilege_subject::Case {
            name: "unix_success",
            unix_listener: true,
            listener_count: 1,
            ..
        },
        privilege_subject::Case {
            name: "cap_unavailable",
            requested: true,
            authorized: false,
            ..
        },
        privilege_subject::Case {
            name: "target_rejected",
            selected: false,
            ..
        },
    ];
}

fn early_failures() -> privilege_subject::Case[] {
    return [
        privilege_subject::Case {
            name: "bind_failure",
            fail_stage: 1,
            ..
        },
        privilege_subject::Case {
            name: "exclusive_failure",
            fail_stage: 2,
            ..
        },
        privilege_subject::Case {
            name: "prepare_failure",
            fail_stage: 3,
            ..
        },
        privilege_subject::Case {
            name: "groups_failure",
            fail_stage: 4,
            ..
        },
        privilege_subject::Case {
            name: "gid_failure",
            fail_stage: 5,
            ..
        },
        privilege_subject::Case {
            name: "uid_failure",
            fail_stage: 6,
            ..
        },
        privilege_subject::Case {
            name: "reduce_failure",
            fail_stage: 7,
            ..
        },
        privilege_subject::Case {
            name: "verify_failure",
            identity_valid: false,
            ..
        },
    ];
}

fn late_failures() -> privilege_subject::Case[] {
    return [
        privilege_subject::Case {
            name: "runtime_failure",
            handoff_runtime: false,
            fail_stage: 9,
            ..
        },
        privilege_subject::Case {
            name: "post_handoff_failure",
            fail_stage: 9,
            ..
        },
        privilege_subject::Case {
            name: "close_failure",
            handoff_runtime: false,
            fail_stage: 10,
            ..
        },
        privilege_subject::Case {
            name: "release_failure",
            unix_listener: true,
            listener_count: 1,
            handoff_runtime: false,
            fail_stage: 10,
            ..
        },
    ];
}

fn all_cases() -> privilege_subject::Case[] {
    var result: privilege_subject::Case[>..] = [];
    result.append(successful_cases());
    result.append(early_failures());
    result.append(late_failures());
    return result;
}

fn production_rows(cases: privilege_subject::Case[:]) -> u8[>..] {
    var data: u8[>..] = [];
    for spec in cases {
        privilege_subject::trace(data, spec);
    }
    return data;
}

fn replay_spec() -> observations::ReplaySpec {
    return observations::ReplaySpec {
        machine: "ProcessPrivileges",
        contract: "standalone/process-privileges/ProcessPrivileges",
        control_label: "verify_failure",
        control_field: "admitted",
        control_expected: "false",
        control_replacement: "true",
        control_name: "verification_failure_published_runtime_eligibility",
    };
}

fn run_replay() {
    let cases = all_cases();
    let data = production_rows(cases);
    let spec = replay_spec();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == 220);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    print("ProcessPrivileges production replay passed ", count, " rows across ", cases.len, " cases");
}
