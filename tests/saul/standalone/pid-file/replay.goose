import cli from "../../../../cmd/silly-server";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.subject;

fn successful_cases() -> pid_subject::Case[] {
    return [
        pid_subject::Case {
            name: "owned",
            ..
        },
        pid_subject::Case {
            name: "check",
            check: true,
            ..
        },
        pid_subject::Case {
            name: "verify_failure",
            verified: false,
            ..
        },
        pid_subject::Case {
            name: "pending_stop",
            pending: true,
            ..
        },
        pid_subject::Case {
            name: "conflict",
            foreign: true,
            ..
        },
        pid_subject::Case {
            name: "stale",
            foreign: true,
            dead: true,
            ..
        },
        pid_subject::Case {
            name: "foreign_replacement",
            displacement: 2,
            ..
        },
        pid_subject::Case {
            name: "missing",
            displacement: 0,
            ..
        },
        pid_subject::Case {
            name: "changed_content",
            change_content: true,
            ..
        },
        pid_subject::Case {
            name: "post_claim_failure",
            post_failure: true,
            ..
        },
    ];
}

fn failure_cases() -> pid_subject::Case[] {
    return [
        pid_subject::Case {
            name: "parent_failure",
            failure: 1,
            ..
        },
        pid_subject::Case {
            name: "stage_failure",
            failure: 2,
            ..
        },
        pid_subject::Case {
            name: "lock_failure",
            failure: 3,
            ..
        },
        pid_subject::Case {
            name: "write_failure",
            failure: 4,
            ..
        },
        pid_subject::Case {
            name: "publish_failure",
            failure: 5,
            ..
        },
        pid_subject::Case {
            name: "candidate_lock_failure",
            failure: 6,
            foreign: true,
            dead: true,
            ..
        },
    ];
}

fn::main() {
    var data: u8[>..] = [];
    for spec in successful_cases() {
        pid_subject::trace(data, spec);
    }
    for spec in failure_cases() {
        pid_subject::trace(data, spec);
    }
    let spec = observations::ReplaySpec {
        machine: "PidFile",
        contract: "standalone/pid-file/PidFile",
        control_label: "foreign_replacement",
        control_field: "removed",
        control_expected: "0",
        control_replacement: "2",
        control_name: "foreign_generation_removal",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    assert(observations::replay_observations(bundle, spec, data, false) == 64);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    print("PidFile production replay passed");
}
