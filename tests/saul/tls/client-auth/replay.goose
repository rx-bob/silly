import observations from "../../observations";
import saul from "../../../../../saul.goose";

import os;
import std;

import.subject;

let EXPECTED_OBSERVATIONS = 38;

fn::main() {
    let argv = args();
    assert(argv.len == 2);
    var data: u8[>..] = [];
    assert(read_file(argv[1], data));
    let spec = client_auth_subject::replay_spec();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = observations::replay_observations(bundle, spec, data, true);
    assert(count > control_rows);
    print("client-auth production replay observations=", count, " negative controls=1");
}
