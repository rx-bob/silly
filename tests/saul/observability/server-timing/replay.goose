import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import.subject;

fn main() {
    let data = server_timing_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "ServerTiming",
        contract: "observability/server-timing/ServerTiming",
        control_label: "h1-enforced-payload-ack",
        control_field: "duration",
        control_expected: "21",
        control_replacement: "0",
        control_name: "server_timing_stale_duration",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("server timing production replay rows=", rows);
    assert(rows == 34);
}
