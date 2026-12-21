namespace h2_priority_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn::main() {
    // 1. HEADERS+PRIORITY / PRIORITY frame: exclusive=1, parent=3, weight_byte=63 -> weight=64
    let payload: u8[5] = [0x80, 0x00, 0x00, 0x03, 63];
    let fields = silly::h2_decode_priority_fields(payload);
    assert(fields.exclusive == true);
    assert(fields.parent == 3);
    assert(fields.weight == 64);

    // 2. Apply to AccessH2Telemetry
    var h2 = silly::AccessH2Telemetry {
    };
    assert(h2.priority_received_set == false);
    assert(h2.priority_received_weight == 16);
    assert(h2.priority_actual_weight == 16);

    silly::h2_apply_priority_fields(h2, fields);
    assert(h2.priority_received_set == true);
    assert(h2.priority_received_exclusive == true);
    assert(h2.priority_received_parent == 3);
    assert(h2.priority_received_weight == 64);
    assert(h2.priority_actual_parent == 3);
    assert(h2.priority_actual_weight == 64);

    // 3. RFC 9218 extensible-priorities
    silly::h2_capture_extensible_priority(h2, "u=1, i");
    assert(h2.extensible_priorities_bytes == 6);
    assert(h2.extensible_priorities[0] == 'u');
    assert(h2.extensible_priorities[5] == 'i');

    // 4. Short payload returns defaults
    let short_payload: u8[3] = [0x80, 0x00, 0x00];
    let def_fields = silly::h2_decode_priority_fields(short_payload);
    assert(def_fields.exclusive == false);
    assert(def_fields.parent == 0);
    assert(def_fields.weight == 16);
}
