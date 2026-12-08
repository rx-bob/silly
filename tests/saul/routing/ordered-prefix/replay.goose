import observations from "../../observations";
import quill from "../../../../vendors/quill";
import route_test from "../../../routing/route_test";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import.pending_subject;
import.selector_subject;
import.subject;

fn::main() {
    let rows = ordered_prefix_subject::trace();
    let expected = [3, 3, 11, 2, 2, 6, 3, 3, 13, 3, 3, 18];
    assert(rows == expected);
    var data = ordered_prefix_subject::dispatch_chain();
    data.append(ordered_prefix_subject::dispatch_exhaustion());
    let spec = observations::ReplaySpec {
        machine: "OrderedPrefixCursor",
        contract: "routing/ordered-prefix/OrderedPrefix",
        control_label: "accept",
        control_field: "phase",
        control_expected: "2",
        control_replacement: "1",
        control_name: "terminal_prefix_attempt_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    assert(observations::replay_observations(bundle, spec, data, false) == 8);
    assert(observations::replay_observations(bundle, spec, data, true) == 3);
    let pending_data = ordered_prefix_pending_subject::pending_trace();
    assert(observations::replay_observations(bundle, spec, pending_data, false) == 15);
    let selector_spec = observations::ReplaySpec {
        machine: "OrderedPrefixSelector",
        contract: "routing/ordered-prefix/OrderedPrefix",
        control_label: "candidate-3",
        control_field: "identity",
        control_expected: "3",
        control_replacement: "2",
        control_name: "selector_winner_mismatch",
    };
    let selector_bundle = observations::open_bundle(selector_spec);
    defer saul::bundle_free(selector_bundle);
    let selector_data = ordered_prefix_selector_subject::selector_trace();
    assert(observations::replay_observations(selector_bundle, selector_spec, selector_data, false) == 7);
    assert(observations::replay_observations(selector_bundle, selector_spec, selector_data, true) == 4);
    print("ordered prefix production replay passed");
}
