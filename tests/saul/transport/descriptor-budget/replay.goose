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

fn cases() -> descriptor_subject::Case[] {
    return [
        descriptor_subject::Case {
            name: "equal_soft",
            ..
        },
        descriptor_subject::Case {
            soft: 34,
            hard: 35,
            ..
        },
        descriptor_subject::Case {
            soft: 34,
            hard: 34,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            sparse: true,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            unlimited: true,
            ..
        },
        descriptor_subject::Case {
            soft: 100,
            unlimited: true,
            soft_unlimited: true,
            ..
        },
        descriptor_subject::Case {
            soft: 90,
            ..
        },
        descriptor_subject::Case {
            connections: 1024,
            ..
        },
        descriptor_subject::Case {
            process: 3,
            soft: 38,
            hard: 38,
            ..
        },
        descriptor_subject::Case {
            process: 5,
            soft: 40,
            hard: 40,
            ..
        },
        descriptor_subject::Case {
            process: 5,
            soft: 39,
            hard: 39,
            ..
        },
        descriptor_subject::Case {
            process: 2147483648,
            ..
        },
        descriptor_subject::Case {
            connections: 256,
            ..
        },
    ];
}

fn failure_cases() -> descriptor_subject::Case[] {
    return [
        descriptor_subject::Case {
            soft: 16,
            failure: 1,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            failure: 2,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            failure: 3,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            failure: 4,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            failure: 5,
            ..
        },
        descriptor_subject::Case {
            soft: 16,
            failure: 6,
            ..
        },
    ];
}

fn listener_cases() -> descriptor_subject::Case[] {
    return [
        descriptor_subject::Case {
            roots: 6,
            connections: 1,
            has_address: false,
            ..
        },
        descriptor_subject::Case {
            roots: 4,
            connections: 16,
            unix: true,
            ..
        },
        descriptor_subject::Case {
            address: "localhost",
            ..
        },
    ];
}

fn::main() {
    var data: u8[>..] = [];
    for spec in cases() {
        descriptor_subject::trace(data, spec);
    }
    for spec in failure_cases() {
        descriptor_subject::trace(data, spec);
    }
    for spec in listener_cases() {
        descriptor_subject::trace(data, spec);
    }
    descriptor_subject::managed_roles(data);
    descriptor_subject::ticket_roles(data);
    descriptor_subject::acme_ticket_roles(data);
    descriptor_subject::ticket_candidate_roles(data);
    descriptor_subject::acme_roles(data);
    descriptor_subject::ocsp_roles(data);
    let spec = observations::ReplaySpec {
        machine: "DescriptorBudget",
        contract: "transport/descriptor-budget/DescriptorBudget",
        control_label: "equal_soft",
        control_field: "required",
        control_expected: "35",
        control_replacement: "34",
        control_name: "required_descriptor_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == 336);
    assert(observations::replay_observations(bundle, spec, data, true) == 2);
    let ticket_spec = observations::ReplaySpec {
        machine: "DescriptorBudget",
        contract: "transport/descriptor-budget/DescriptorBudget",
        control_label: "ticket_master_exact",
        control_field: "required",
        control_expected: "12",
        control_replacement: "11",
        control_name: "ticket_master_required_descriptor_mismatch",
    };
    assert(observations::replay_observations(bundle, ticket_spec, data, true) > 2);
    print("DescriptorBudget production replay passed ", count, " rows");
}
