namespace http3_wire;

// RFC 9114 §7.2.4.1 & RFC 9204 §5 Setting Identifiers
let SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
let SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
let SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

// Forbidden HTTP/2 setting identifiers (RFC 9114 §7.2.4.1)
let SETTING_H2_ENABLE_PUSH: u64 = 0x02;
let SETTING_H2_MAX_CONCURRENT_STREAMS: u64 = 0x03;
let SETTING_H2_INITIAL_WINDOW_SIZE: u64 = 0x04;
let SETTING_H2_MAX_FRAME_SIZE: u64 = 0x05;

let DEFAULT_MAX_FIELD_SECTION_SIZE: u64 = 16384;

struct Http3Settings {
    qpack_max_table_capacity: u64 = 0,
    max_field_section_size: u64 = DEFAULT_MAX_FIELD_SECTION_SIZE,
    qpack_blocked_streams: u64 = 0,
}

struct SettingsDecodeResult {
    ok: bool = true,
    error_code: u64 = H3_NO_ERROR,
    settings: Http3Settings = Http3Settings {},
}

fn is_forbidden_h2_setting(id: u64) -> bool {
    return id == SETTING_H2_ENABLE_PUSH
        || id == SETTING_H2_MAX_CONCURRENT_STREAMS
        || id == SETTING_H2_INITIAL_WINDOW_SIZE
        || id == SETTING_H2_MAX_FRAME_SIZE;
}

fn push_varint(out: u8[..64]&, value: u64) {
    let encoded = encode_varint_bytes(value);
    for i in encoded.len {
        out.push(encoded[i]);
    }
}

fn encode_local_settings(max_field_section_size: u64) -> u8[..64] {
    var payload: u8[..64] = [];
    push_varint(payload, SETTING_QPACK_MAX_TABLE_CAPACITY);
    push_varint(payload, 0);
    push_varint(payload, SETTING_MAX_FIELD_SECTION_SIZE);
    push_varint(payload, max_field_section_size);
    push_varint(payload, SETTING_QPACK_BLOCKED_STREAMS);
    push_varint(payload, 0);

    var frame: u8[..64] = [];
    push_varint(frame, FRAME_SETTINGS);
    push_varint(frame, payload.len as u64);
    for i in payload.len {
        frame.push(payload[i]);
    }
    return frame;
}

fn decode_settings_payload(payload: u8[:]) -> SettingsDecodeResult {
    var settings = Http3Settings {};
    var seen_ids: u64[64] = [0; 64];
    var seen_count: i64 = 0;
    var offset: i64 = 0;

    while offset < payload.len {
        let id_res = decode_varint(payload[offset..payload.len]);
        if id_res.status != VarintStatus.Ok {
            return SettingsDecodeResult {
                ok: false,
                error_code: H3_FRAME_ERROR,
                ..
            };
        }
        offset += id_res.consumed;

        let val_res = decode_varint(payload[offset..payload.len]);
        if val_res.status != VarintStatus.Ok {
            return SettingsDecodeResult {
                ok: false,
                error_code: H3_FRAME_ERROR,
                ..
            };
        }
        offset += val_res.consumed;

        let id = id_res.value;
        if is_forbidden_h2_setting(id) {
            return SettingsDecodeResult {
                ok: false,
                error_code: H3_SETTINGS_ERROR,
                ..
            };
        }

        for i in seen_count {
            if seen_ids[i] == id {
                return SettingsDecodeResult {
                    ok: false,
                    error_code: H3_SETTINGS_ERROR,
                    ..
                };
            }
        }
        if seen_count >= 64 {
            return SettingsDecodeResult {
                ok: false,
                error_code: H3_SETTINGS_ERROR,
                ..
            };
        }
        seen_ids[seen_count] = id;
        seen_count += 1;

        if id == SETTING_QPACK_MAX_TABLE_CAPACITY {
            settings.qpack_max_table_capacity = val_res.value;
        } else if id == SETTING_MAX_FIELD_SECTION_SIZE {
            settings.max_field_section_size = val_res.value;
        } else if id == SETTING_QPACK_BLOCKED_STREAMS {
            settings.qpack_blocked_streams = val_res.value;
        }
    }

    return SettingsDecodeResult {
        ok: true,
        error_code: H3_NO_ERROR,
        settings: settings,
    };
}
