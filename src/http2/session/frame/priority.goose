namespace silly;

import src.http2.wire.settings;
import src.observability.access_log.telemetry;

struct H2PriorityFields {
    exclusive: bool = false,
    parent: i64 = 0,
    weight: i64 = 16,
}

fn h2_decode_priority_fields(payload: const u8[:]) -> H2PriorityFields {
    if payload.len < 5 {
        return H2PriorityFields {
        };
    }
    let raw = http2_wire::settings_u32(payload[..4]);
    let exclusive = (payload[0] & 0x80) != 0;
    let parent = raw & 0x7FFFFFFF;
    let weight = (payload[4] as i64) + 1;
    return H2PriorityFields {
        exclusive: exclusive,
        parent: parent,
        weight: weight,
    };
}

fn h2_apply_priority_fields(h2: AccessH2Telemetry&, fields: H2PriorityFields) {
    h2.priority_received_set = true;
    h2.priority_received_exclusive = fields.exclusive;
    h2.priority_received_parent = fields.parent;
    h2.priority_received_weight = fields.weight;
    h2.priority_actual_parent = fields.parent;
    h2.priority_actual_weight = fields.weight;
}

fn h2_capture_extensible_priority(h2: AccessH2Telemetry&, value: const u8[:]) {
    let n = if value.len < h2.extensible_priorities.len {
        value.len
    } else {
        h2.extensible_priorities.len
    };
    for i in n {
        h2.extensible_priorities[i] = value[i];
    }
    h2.extensible_priorities_bytes = n;
}
