namespace silly;

import src.server.connection.connection;
import src.tunnel.tunnel_types;

fn tunnel_poll_slots(options: TunnelOptions) -> i64 {
    return if options.enabled && options.max_tunnels > 0 {
        options.max_tunnels
    } else {
        0
    };
}

fn connect_poll_extra_slots(tunnel_slots_count: i64, connect_base: i64) -> i64 {
    if tunnel_slots_count <= 0 {
        return 0;
    }
    let avail = max(0, silly_transport::POLL_MAX - connect_base);
    return min(1 + 2 * tunnel_slots_count, avail);
}

fn tunnel_bind_storage(slots: TunnelSlot[:], ring_bytes: u8[:]) {
    let count = slots.len;
    if count <= 0 || ring_bytes.len < count * 2 * TUNNEL_RING_CAP {
        return;
    }
    for index in count {
        let base = index * 2 * TUNNEL_RING_CAP;
        slots[index].ds_to_us = TunnelRing {
            buf: ring_bytes[base..base + TUNNEL_RING_CAP],
            ..
        };
        slots[index].us_to_ds = TunnelRing {
            buf: ring_bytes[base + TUNNEL_RING_CAP..base + 2 * TUNNEL_RING_CAP],
            ..
        };
    }
}

fn tunnel_allocate_slot(tunnels: TunnelStorage&, connection_index: i64, generation: u64, now: i64) -> i64 {
    for index in tunnels.slots.len {
        let slot .= tunnels.slots[index];
        if !slot.active {
            tunnel_ring_reset(slot.ds_to_us);
            tunnel_ring_reset(slot.us_to_ds);
            slot.active = true;
            slot.connection_index = connection_index;
            slot.generation = generation;
            slot.upstream = silly_transport::Descriptor {
            };
            slot.connect_phase = TunnelConnectPhase.Connected;
            slot.us_tls_provider = 0;
            slot.us_tls_context = 0;
            slot.us_tls_session = 0;
            slot.us_tls_want = 0;
            slot.us_tls_operation = 0;
            slot.us_tls_write_len = 0;
            slot.us_tls_write_identity = 0;
            slot.us_tls_write_start = 0;
            slot.us_tls_failure_code = 0;
            slot.ds_eof = false;
            slot.us_eof = false;
            slot.ds_write_shutdown = false;
            slot.us_write_shutdown = false;
            slot.us_read_armed = true;
            slot.last_progress_ms = now;
            slot.lease_id = 0;
            return index;
        }
    }
    return -1;
}

fn tunnel_release_slot(tunnels: TunnelStorage&, slot_index: i64) {
    if slot_index < 0 || slot_index >= tunnels.slots.len {
        return;
    }
    let slot .= tunnels.slots[slot_index];
    if slot.us_tls_session != 0 {
        let session = slot.us_tls_session;
        slot.us_tls_session = 0;
        silly_transport::silly_native_tls_release(slot.us_tls_provider, session);
    }
    silly_transport::close(slot.upstream);
    tunnel_ring_reset(slot.ds_to_us);
    tunnel_ring_reset(slot.us_to_ds);
    slot.active = false;
    slot.connection_index = -1;
    slot.generation = 0;
    slot.us_tls_provider = 0;
    slot.us_tls_context = 0;
    slot.us_tls_want = 0;
    slot.us_tls_operation = 0;
    slot.us_tls_write_len = 0;
    slot.us_tls_write_identity = 0;
    slot.us_tls_write_start = 0;
    slot.us_tls_failure_code = 0;
    slot.ds_eof = false;
    slot.us_eof = false;
    slot.ds_write_shutdown = false;
    slot.us_write_shutdown = false;
    slot.us_read_armed = true;
    slot.last_progress_ms = 0;
    slot.lease_id = 0;
}

fn tunnel_close_connection(tunnels: TunnelStorage&, connection: Connection&) {
    if connection.tunnel_slot >= 0 {
        tunnel_release_slot(tunnels, connection.tunnel_slot);
        connection.tunnel_slot = -1;
    }
    if connection.phase != ConnectionPhase.Free {
        release_connection(connection);
    }
}

fn tunnel_any_active(tunnels: TunnelStorage&) -> bool {
    for &slot in tunnels.slots {
        if slot.active {
            return true;
        }
    }
    return false;
}
