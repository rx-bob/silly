import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import os;
import std;

import.subject;

fn::main() {
    let argv = args();
    assert(argv.len == 2);
    let cases = [
        layered_subject::Case {
            name: "merge-winner",
            ..
        },
        layered_subject::Case {
            name: "later-fills",
            first: 0,
            ..
        },
        layered_subject::Case {
            name: "explicit-before",
            explicit: 3,
            before: true,
            host: 2,
            ..
        },
        layered_subject::Case {
            name: "explicit-after",
            explicit: 3,
            host: 2,
            path: 3,
            ..
        },
        layered_subject::Case {
            name: "included",
            include: true,
            host: 2,
            ..
        },
        layered_subject::Case {
            name: "included-override",
            explicit: 3,
            include: true,
            ..
        },
        layered_subject::Case {
            name: "one-short",
            short: true,
            ..
        },
        layered_subject::Case {
            name: "late-invalid",
            invalid: true,
            ..
        },
    ];
    var data: u8[>..] = [];
    for spec in cases {
        layered_subject::trace_case(data, spec, argv[1]);
    }
    let spec = observations::ReplaySpec {
        machine: "LayeredConfig",
        contract: "config/layered/LayeredConfig",
        control_label: "merge-winner",
        control_field: "winner",
        control_expected: "1",
        control_replacement: "2",
        control_name: "merge_winner_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    assert(observations::replay_observations(bundle, spec, data, false) == 16);
    assert(observations::replay_observations(bundle, spec, data, true) == 1);
    print("LayeredConfig production replay passed 16 rows");
}
