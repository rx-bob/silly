import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import std;

import .subject;

let EXPECTED_OBSERVATIONS = 8;

fn::main() {
    let data = http3_session_subject::trace();
    let specs = [
        observations::ReplaySpec {
            machine: "Http3Session",
            contract: "http3/session/Http3Session",
            control_label: "release_with_gen",
            control_field: "stale_release_rejected",
            control_expected: "true",
            control_replacement: "false",
            control_name: "stale_gen_releases_slot",
        },
        observations::ReplaySpec {
            machine: "Http3Session",
            contract: "http3/session/Http3Session",
            control_label: "complete_terminal",
            control_field: "completion_count",
            control_expected: "1",
            control_replacement: "2",
            control_name: "double_complete_on_reset",
        },
        observations::ReplaySpec {
            machine: "Http3Session",
            contract: "http3/session/Http3Session",
            control_label: "send_goaway",
            control_field: "goaway_monotone_ok",
            control_expected: "true",
            control_replacement: "false",
            control_name: "goaway_id_increases",
        },
        observations::ReplaySpec {
            machine: "Http3Session",
            contract: "http3/session/Http3Session",
            control_label: "send_goaway",
            control_field: "admitted_past_goaway",
            control_expected: "false",
            control_replacement: "true",
            control_name: "admit_past_goaway_cutoff",
        },
        observations::ReplaySpec {
            machine: "Http3Session",
            contract: "http3/session/Http3Session",
            control_label: "reset_primary_stream",
            control_field: "sibling_open",
            control_expected: "true",
            control_replacement: "false",
            control_name: "reset_closes_sibling",
        },
        observations::ReplaySpec {
            machine: "Http3Session",
            contract: "http3/session/Http3Session",
            control_label: "check_disabled",
            control_field: "alt_svc_emitted",
            control_expected: "false",
            control_replacement: "true",
            control_name: "emit_alt_svc_when_disabled",
        },
    ];
    for spec in specs {
        let bundle = observations::open_bundle(spec);
        defer saul::bundle_free(bundle);
        let count = observations::replay_observations(bundle, spec, data, false);
        assert(count == EXPECTED_OBSERVATIONS);
        let control_rows = observations::replay_observations(bundle, spec, data, true);
        assert(count > control_rows);
    }
    print("http3 session replay observations=", EXPECTED_OBSERVATIONS, " negative controls=6");
}
