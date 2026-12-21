namespace silly;

import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;
import src.transport.transport;

fn copy_c_bytes(dst: u8[:], src: const u8[:]) -> i64 {
    let limit = if dst.len < src.len {
        dst.len
    } else {
        src.len
    };
    var i: i64 = 0;
    while i < limit && src[i] != 0 {
        dst[i] = src[i];
        i += 1;
    }
    return i;
}

fn copy_fixed_bytes(dst: u8[:], src: const u8[:]) -> i64 {
    let limit = if dst.len < src.len {
        dst.len
    } else {
        src.len
    };
    var i: i64 = 0;
    while i < limit {
        dst[i] = src[i];
        i += 1;
    }
    return limit;
}

fn populate_tls_telemetry(tls: AccessTlsTelemetry&, raw: silly_transport::TlsTelemetry) {
    tls.active = true;
    tls.backend_bytes = copy_fixed_bytes(tls.backend, "openssl");
    tls.protocol_version_bytes = copy_c_bytes(tls.protocol_version, raw.version);
    tls.cipher_bytes = copy_c_bytes(tls.cipher, raw.cipher);
    tls.cipher_bits = raw.cipher_bits;
    tls.session_reused = raw.session_reused;
    tls.session_id_bytes = copy_c_bytes(tls.session_id, raw.session_id_hex);
    tls.server_name_bytes = copy_c_bytes(tls.server_name, raw.server_name);
    tls.negotiated_protocol_bytes = copy_c_bytes(tls.negotiated_protocol, raw.alpn);
    tls.ech_config_id = -1;
    tls.ech_kem_bytes = 0;
    tls.ech_cipher_bytes = 0;
    tls.ech_cipher_bits = -1;
}

fn capture_tls_telemetry(hooks: HookState&, connection: Connection&, selection_fields: i64) {
    if connection.tls_session == 0 || (selection_fields & ACCESS_CAP_TLS) == 0 {
        return;
    }
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    let tls .= hooks.access_telemetry[connection.slot].tls;
    if tls.active {
        return;
    }
    var raw = silly_transport::TlsTelemetry {
        version: [0; 16],
        cipher: [0; 64],
        session_id_hex: [0; 65],
        server_name: [0; 256],
        alpn: [0; 32],
        ..
    };
    if silly_transport::silly_native_tls_telemetry(connection.tls_provider, connection.tls_session, raw) == 0 {
        return;
    }
    populate_tls_telemetry(tls, raw);
}
