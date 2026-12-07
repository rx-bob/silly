import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.ingress_subject;
import.subject;

let EXPECTED_OBSERVATIONS = 16;

fn::main() {
    let data = http2_windows_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "Http2Windows",
        contract: "http2/windows/Http2Windows",
        control_label: "first-offer",
        control_field: "connection_send",
        control_expected: "3",
        control_replacement: "4",
        control_name: "http2_windows_wrong_connection",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = observations::replay_observations(bundle, spec, data, true);
    assert(count > control_rows);
    print("http2 windows production replay observations=", count, " negative controls=1");
    let receive = observations::ReplaySpec {
        machine: "Http2Receive",
        contract: "http2/windows/Http2Windows",
        control_label: "commit",
        control_field: "available",
        control_expected: "2",
        control_replacement: "3",
        control_name: "http2_receive_duplicate_grant",
    };
    let receive_bundle = observations::open_bundle(receive);
    defer saul::bundle_free(receive_bundle);
    let trace = http2_windows_subject::receive_trace();
    assert(observations::replay_observations(receive_bundle, receive, trace, false) == 15);
    assert(observations::replay_observations(receive_bundle, receive, trace, true) < 15);
    print("http2 receive production replay observations=15 negative controls=1");
    let ingress = observations::ReplaySpec {
        machine: "Http2Ingress",
        contract: "http2/windows/Http2Windows",
        control_label: "padded-data",
        control_field: "first_retained",
        control_expected: "2",
        control_replacement: "3",
        control_name: "http2_ingress_padding_retained",
    };
    let ingress_bundle = observations::open_bundle(ingress);
    defer saul::bundle_free(ingress_bundle);
    let ingress_trace = http2_windows_subject::production_receive_trace();
    let ingress_count = observations::replay_observations(ingress_bundle, ingress, ingress_trace, false);
    assert(ingress_count == 13);
    assert(observations::replay_observations(ingress_bundle, ingress, ingress_trace, true) < ingress_count);
    print("http2 receive ingress production replay observations=", ingress_count, " negative controls=1");
}
