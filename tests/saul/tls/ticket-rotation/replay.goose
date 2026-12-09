import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import os;
import std;

import.subject;

fn::main() {
    let argv = args();
    assert(argv.len == 3);
    var data: u8[>..] = [];
    rotation_subject::trace(data, argv[1], argv[2]);
    let spec = observations::ReplaySpec {
        machine: "TicketRotation",
        contract: "tls/ticket-rotation/TicketRotation",
        control_label: "initial_window",
        control_field: "issue_end",
        control_expected: "1250",
        control_replacement: "1249",
        control_name: "ticket_rotation_issue_cutoff_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == 111);
    assert(observations::replay_observations(bundle, spec, data, true) == 1);
    let age = observations::ReplaySpec {
        machine: "TicketRotation",
        contract: "tls/ticket-rotation/TicketRotation",
        control_label: "metadata_cutoff",
        control_field: "metadata_allowed",
        control_expected: "false",
        control_replacement: "true",
        control_name: "ticket_rotation_session_age_mismatch",
    };
    assert(observations::replay_observations(bundle, age, data, true) == 102);
    print("TicketRotation production replay passed ", count, " rows");
}
