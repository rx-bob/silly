import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn make_sample_raw_tls() -> silly_transport::TlsTelemetry {
    return silly_transport::TlsTelemetry {
        version: [
            'T' as u8, 'L' as u8, 'S' as u8, 'v' as u8, '1' as u8, '.' as u8, '3' as u8,
            0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        cipher: [
            'T' as u8, 'L' as u8, 'S' as u8, '_' as u8, 'A' as u8, 'E' as u8, 'S' as u8,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
        ],
        cipher_bits: 256,
        session_reused: 1,
        session_id_hex: [
            'a' as u8, 'b' as u8, 'c' as u8, 'd' as u8,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        server_name: [
            'e' as u8, 'x' as u8, 'a' as u8, 'm' as u8, 'p' as u8, 'l' as u8, 'e' as u8,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        alpn: [
            'h' as u8, '2' as u8,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        ech_present: 0,
    };
}

fn main() {
    var tls = silly::AccessTlsTelemetry {
    };
    let raw = make_sample_raw_tls();
    silly::populate_tls_telemetry(tls, raw);
    assert(tls.active);
    assert(tls.backend_bytes == 7);
    assert(tls.protocol_version_bytes == 7);
    assert(tls.cipher_bytes == 7);
    assert(tls.cipher_bits == 256);
    assert(tls.session_reused == 1);
    assert(tls.session_id_bytes == 4);
    assert(tls.server_name_bytes == 7);
    assert(tls.negotiated_protocol_bytes == 2);
    assert(tls.ech_config_id == -1);
    assert(tls.ech_kem_bytes == 0);
    assert(tls.ech_cipher_bytes == 0);
    assert(tls.ech_cipher_bits == -1);

    var slots: silly::AccessTelemetry[1] = [silly::AccessTelemetry {
        ..
    }];
    slots[0].connection_id = 42;
    slots[0].tls = tls;
    var hooks = silly::HookState {
        access_telemetry: slots,
        ..
    };
    silly::reset_slot_access_telemetry(hooks, 0);
    assert(hooks.access_telemetry[0].connection_id == 42);
    assert(hooks.access_telemetry[0].tls.active);
    assert(hooks.access_telemetry[0].tls.cipher_bits == 256);
}
