import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import subject;

fn::main() {
    var data: u8[>..] = [];
    for fail in 10 {
        unix_subject::trace(data, unix_subject::Case {
                fail: fail,
                ..
            });
    }
    unix_subject::trace(data, unix_subject::Case {
            check: true,
            ..
        });
    unix_subject::trace(data, unix_subject::Case {
            observation: 2,
            label: "replacement",
            ..
        });
    unix_subject::trace(data, unix_subject::Case {
            observation: 3,
            ..
        });
    unix_subject::trace(data, unix_subject::Case {
            observation: 4,
            ..
        });
    unix_subject::trace(data, unix_subject::Case {
            unlink_ok: false,
            ..
        });
    unix_subject::trace(data, unix_subject::Case {
            check: true,
            unlink_ok: false,
            ..
        });
    unix_subject::trace(data, unix_subject::Case {
            fail: 8,
            unlink_ok: false,
            ..
        });
    let spec = observations::ReplaySpec {
        machine: "UnixListener",
        contract: "transport/unix-listener/UnixListener",
        control_label: "replacement",
        control_field: "unlinked",
        control_expected: "0",
        control_replacement: "1",
        control_name: "replacement_unlink_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == 68);
    let control = observations::replay_observations(bundle, spec, data, true);
    assert(control == 46);
    print("UnixListener production replay passed ", count, " rows");
}
