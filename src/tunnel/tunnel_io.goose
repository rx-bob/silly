namespace silly;

import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.io.server_io;
import src.tunnel.tunnel_handshake;
import src.tunnel.tunnel_types;

enum TunnelTurnOutcome {
    Active,
    ClosedClean,
    Failed,
}

fn tunnel_ds_interest(connection: Connection&, slot: TunnelSlot&) -> i32 {
    var interest: i32 = 0;
    let can_read = !slot.ds_eof && tunnel_ring_free(slot.ds_to_us) > 0;
    if can_read {
        interest |= silly_transport::READ;
    }
    if !tunnel_ring_empty(slot.us_to_ds) || (slot.us_eof && !slot.ds_write_shutdown) {
        interest |= silly_transport::WRITE;
    }
    if connection.tls_session != 0 && connection.tls_want != 0 {
        if connection.tls_operation == 1 {
            if can_read {
                interest |= connection.tls_want;
            }
        } else if connection.tls_operation == 2 {
            interest |= connection.tls_want;
        }
    }
    return interest;
}

fn tunnel_us_interest(slot: TunnelSlot&) -> i32 {
    if slot.connect_phase == TunnelConnectPhase.Connecting {
        return silly_transport::WRITE;
    }
    if slot.connect_phase == TunnelConnectPhase.TlsHandshake {
        return if slot.us_tls_want != 0 {
            slot.us_tls_want
        } else {
            silly_transport::READ
        };
    }
    var interest: i32 = 0;
    let can_read = slot.us_read_armed && !slot.us_eof && tunnel_ring_free(slot.us_to_ds) > 0;
    if can_read {
        interest |= silly_transport::READ;
    }
    if !tunnel_ring_empty(slot.ds_to_us) || (slot.ds_eof && !slot.us_write_shutdown) {
        interest |= silly_transport::WRITE;
    }
    if slot.us_tls_session != 0 && slot.us_tls_want != 0 {
        if slot.us_tls_operation == 1 {
            if can_read {
                interest |= slot.us_tls_want;
            }
        } else if slot.us_tls_operation == 2 {
            interest |= slot.us_tls_want;
        }
    }
    return interest;
}

fn tunnel_input_pending(tunnels: TunnelStorage&, connection: Connection&) -> bool {
    if connection.tunnel_slot < 0 || connection.tunnel_slot >= tunnels.slots.len {
        return false;
    }
    let slot .= tunnels.slots[connection.tunnel_slot];
    if !slot.active {
        return false;
    }
    if connection.tls_session != 0 && connection.tls_want == 0 && !slot.ds_eof
        && tunnel_ring_free(slot.ds_to_us) > 0
        && silly_transport::silly_native_tls_pending(connection.tls_provider, connection.tls_session) > 0 {
            return true;
    }
    if slot.connect_phase == TunnelConnectPhase.Connected && slot.us_tls_session != 0
        && slot.us_tls_want == 0 && slot.us_read_armed && !slot.us_eof
        && tunnel_ring_free(slot.us_to_ds) > 0
        && silly_transport::silly_native_tls_pending(slot.us_tls_provider, slot.us_tls_session) > 0 {
            return true;
    }
    return false;
}

fn tunnel_expired(tunnels: TunnelStorage&, connection: Connection&, io_timeout_ms: i64, now: i64) -> bool {
    if connection.tunnel_slot < 0 || connection.tunnel_slot >= tunnels.slots.len {
        return false;
    }
    let slot .= tunnels.slots[connection.tunnel_slot];
    if !slot.active {
        return false;
    }
    return timeout_elapsed(now, slot.last_progress_ms, io_timeout_ms);
}

fn tunnel_wait_ms(tunnels: TunnelStorage&, connection: Connection&, io_timeout_ms: i64,
    poll_timeout_ms: i32, now: i64) -> i64 {
        if connection.tunnel_slot < 0 || connection.tunnel_slot >= tunnels.slots.len {
            return poll_timeout_ms;
        }
        let slot .= tunnels.slots[connection.tunnel_slot];
        if !slot.active {
            return poll_timeout_ms;
        }
        return min(poll_timeout_ms as i64, timeout_remaining(now, slot.last_progress_ms, io_timeout_ms));
    }

fn tunnel_ds_read(connection: Connection&, dst: u8[:]) -> silly_transport::IoResult {
    return connection_read(connection, dst);
}

fn tunnel_us_read(slot: TunnelSlot&, dst: u8[:]) -> silly_transport::IoResult {
    if slot.us_tls_session == 0 {
        return silly_transport::read(slot.upstream, dst);
    }
    let raw = silly_transport::silly_native_tls_read(slot.us_tls_provider, slot.us_tls_session, dst);
    let result = tunnel_us_tls_result(slot, raw);
    slot.us_tls_operation = if result.status == silly_transport::IoStatus.WouldBlock {
        1
    } else {
        0
    };
    return result;
}

fn tunnel_plain_write_ring(descriptor: silly_transport::Descriptor, ring: TunnelRing&,
    budget: i64) -> silly_transport::IoResult {
        let first = tunnel_ring_readable_first(ring);
        let second = tunnel_ring_readable_second(ring);
        let first_len = min(first.len, budget);
        let second_len = min(second.len, max(0, budget - first_len));
        let result = silly_transport::write_parts(descriptor, first[..first_len], second[..second_len]);
        if result.status == silly_transport::IoStatus.Ready && result.count > 0 {
            tunnel_ring_consume(ring, result.count);
        }
        return result;
    }

fn tunnel_ds_write(connection: Connection&, ring: TunnelRing&, budget: i64) -> silly_transport::IoResult {
    if connection.tls_session == 0 {
        return tunnel_plain_write_ring(connection.socket, ring, budget);
    }
    let first = tunnel_ring_readable_first(ring);
    let size = if connection.tls_write_len > 0 {
        min(first.len, connection.tls_write_len)
    } else {
        min(first.len, budget)
    };
    if size <= 0 {
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.WouldBlock,
            ..
        };
    }
    let raw = silly_transport::silly_native_tls_write(connection.tls_provider, connection.tls_session,
        first[..size]);
    let result = tls_result(connection, raw);
    if result.status == silly_transport::IoStatus.WouldBlock {
        connection.tls_operation = 2;
        connection.tls_write_len = size;
    } else {
        connection.tls_operation = 0;
        connection.tls_write_len = 0;
        if result.status == silly_transport::IoStatus.Ready && result.count > 0 {
            tunnel_ring_consume(ring, result.count);
        }
    }
    return result;
}

fn tunnel_us_write(slot: TunnelSlot&, ring: TunnelRing&, budget: i64) -> silly_transport::IoResult {
    if slot.us_tls_session == 0 {
        return tunnel_plain_write_ring(slot.upstream, ring, budget);
    }
    let first = tunnel_ring_readable_first(ring);
    let size = if slot.us_tls_write_len > 0 {
        min(first.len, slot.us_tls_write_len)
    } else {
        min(first.len, budget)
    };
    if size <= 0 {
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.WouldBlock,
            ..
        };
    }
    let raw = silly_transport::silly_native_tls_write(slot.us_tls_provider, slot.us_tls_session,
        first[..size]);
    let result = tunnel_us_tls_result(slot, raw);
    if result.status == silly_transport::IoStatus.WouldBlock {
        slot.us_tls_operation = 2;
        slot.us_tls_write_len = size;
    } else {
        slot.us_tls_operation = 0;
        slot.us_tls_write_len = 0;
        if result.status == silly_transport::IoStatus.Ready && result.count > 0 {
            tunnel_ring_consume(ring, result.count);
        }
    }
    return result;
}

fn tunnel_ds_shutdown_write(connection: Connection&) -> bool {
    if connection.tls_session == 0 {
        silly_transport::shutdown_write(connection.socket);
        return true;
    }
    let raw = silly_transport::silly_native_tls_close(connection.tls_provider, connection.tls_session);
    if raw == -1 || raw == -2 {
        connection.tls_want = if raw == -1 {
            silly_transport::READ
        } else {
            silly_transport::WRITE
        };
        connection.tls_operation = 2;
        return false;
    }
    connection.tls_want = 0;
    connection.tls_operation = 0;
    return true;
}

fn tunnel_us_shutdown_write(slot: TunnelSlot&) -> bool {
    if slot.us_tls_session == 0 {
        silly_transport::shutdown_write(slot.upstream);
        return true;
    }
    let raw = silly_transport::silly_native_tls_close(slot.us_tls_provider, slot.us_tls_session);
    if raw == -1 || raw == -2 {
        slot.us_tls_want = if raw == -1 {
            silly_transport::READ
        } else {
            silly_transport::WRITE
        };
        slot.us_tls_operation = 2;
        return false;
    }
    slot.us_tls_want = 0;
    slot.us_tls_operation = 0;
    return true;
}

fn tunnel_drain_to_ds(connection: Connection&, slot: TunnelSlot&, budget: i64,
    progress: bool&) -> bool {
        var written: i64 = 0;
        while !tunnel_ring_empty(slot.us_to_ds) && written < budget {
            let res = tunnel_ds_write(connection, slot.us_to_ds, budget - written);
            if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
                written += res.count;
                progress = true;
            } else if res.status == silly_transport::IoStatus.WouldBlock
                || res.status == silly_transport::IoStatus.Interrupted {
                    break;
            } else {
                return false;
            }
        }
        return true;
    }

fn tunnel_drain_to_us(slot: TunnelSlot&, budget: i64, progress: bool&) -> bool {
    if slot.connect_phase != TunnelConnectPhase.Connected {
        return true;
    }
    var written: i64 = 0;
    while !tunnel_ring_empty(slot.ds_to_us) && written < budget {
        let res = tunnel_us_write(slot, slot.ds_to_us, budget - written);
        if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
            written += res.count;
            progress = true;
        } else if res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted {
                break;
        } else {
            return false;
        }
    }
    return true;
}

fn tunnel_read_ds(connection: Connection&, slot: TunnelSlot&, budget: i64,
    progress: bool&) -> i64 {
        var read_bytes: i64 = 0;
        while !slot.ds_eof && tunnel_ring_free(slot.ds_to_us) > 0 && read_bytes < budget {
            let dst = tunnel_ring_writable_first(slot.ds_to_us);
            let limit = min(dst.len, budget - read_bytes);
            if limit <= 0 {
                break;
            }
            let res = tunnel_ds_read(connection, dst[..limit]);
            if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
                tunnel_ring_commit(slot.ds_to_us, res.count);
                read_bytes += res.count;
                progress = true;
            } else if res.status == silly_transport::IoStatus.Closed {
                slot.ds_eof = true;
                progress = true;
                break;
            } else if res.status == silly_transport::IoStatus.WouldBlock
                || res.status == silly_transport::IoStatus.Interrupted {
                    break;
            } else {
                return -1;
            }
        }
        return read_bytes;
    }

fn tunnel_read_us(slot: TunnelSlot&, budget: i64, progress: bool&) -> i64 {
    if slot.connect_phase != TunnelConnectPhase.Connected || !slot.us_read_armed {
        return 0;
    }
    var read_bytes: i64 = 0;
    while !slot.us_eof && tunnel_ring_free(slot.us_to_ds) > 0 && read_bytes < budget {
        let dst = tunnel_ring_writable_first(slot.us_to_ds);
        let limit = min(dst.len, budget - read_bytes);
        if limit <= 0 {
            break;
        }
        let res = tunnel_us_read(slot, dst[..limit]);
        if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
            tunnel_ring_commit(slot.us_to_ds, res.count);
            read_bytes += res.count;
            progress = true;
        } else if res.status == silly_transport::IoStatus.Closed {
            slot.us_eof = true;
            progress = true;
            break;
        } else if res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted {
                break;
        } else {
            return -1;
        }
    }
    return read_bytes;
}

fn tunnel_pump_turn(tunnels: TunnelStorage&, connection: Connection&, params: TunnelPumpParams) -> TunnelTurnOutcome {
    if connection.tunnel_slot < 0 || connection.tunnel_slot >= tunnels.slots.len {
        return TunnelTurnOutcome.Failed;
    }
    let slot .= tunnels.slots[connection.tunnel_slot];
    if !slot.active {
        return TunnelTurnOutcome.Failed;
    }
    if (params.ds_events & silly_transport::ERROR) != 0 || (params.us_events & silly_transport::ERROR) != 0 {
        return TunnelTurnOutcome.Failed;
    }
    if timeout_elapsed(params.now, slot.last_progress_ms, params.io_timeout_ms) {
        return TunnelTurnOutcome.Failed;
    }
    var progress = false;
    if slot.connect_phase != TunnelConnectPhase.Connected {
        if !tunnel_handshake_step(slot, params.us_events) {
            return TunnelTurnOutcome.Failed;
        }
        if slot.connect_phase == TunnelConnectPhase.Connected {
            progress = true;
        }
    }
    if !tunnel_drain_to_ds(connection, slot, params.budget, progress) {
        return TunnelTurnOutcome.Failed;
    }
    if !tunnel_drain_to_us(slot, params.budget, progress) {
        return TunnelTurnOutcome.Failed;
    }
    let ds_read = tunnel_read_ds(connection, slot, params.budget, progress);
    if ds_read < 0 {
        return TunnelTurnOutcome.Failed;
    }
    let us_read = tunnel_read_us(slot, params.budget, progress);
    if us_read < 0 {
        return TunnelTurnOutcome.Failed;
    }
    if us_read > 0 && !tunnel_drain_to_ds(connection, slot, params.budget, progress) {
        return TunnelTurnOutcome.Failed;
    }
    if ds_read > 0 && !tunnel_drain_to_us(slot, params.budget, progress) {
        return TunnelTurnOutcome.Failed;
    }
    if slot.ds_eof && tunnel_ring_empty(slot.ds_to_us) && !slot.us_write_shutdown
        && slot.connect_phase == TunnelConnectPhase.Connected {
            if tunnel_us_shutdown_write(slot) {
                slot.us_write_shutdown = true;
                progress = true;
            }
    }
    if slot.us_eof && tunnel_ring_empty(slot.us_to_ds) && !slot.ds_write_shutdown {
        if tunnel_ds_shutdown_write(connection) {
            slot.ds_write_shutdown = true;
            progress = true;
        }
    }
    if progress {
        slot.last_progress_ms = params.now;
        connection.active_ms = params.now;
    }
    if slot.ds_eof && slot.us_eof && tunnel_ring_empty(slot.ds_to_us) && tunnel_ring_empty(slot.us_to_ds)
        && slot.ds_write_shutdown && slot.us_write_shutdown {
            return TunnelTurnOutcome.ClosedClean;
    }
    return TunnelTurnOutcome.Active;
}
