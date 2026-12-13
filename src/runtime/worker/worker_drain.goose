namespace silly;

import src.http2.session.drain.lifecycle;
import src.runtime.core.runtime_control;
import src.tunnel.tunnel_slots;

fn worker_control_stage<D, O>(storage: ServerStorage&, driver: D&, now: i64) -> i32 {
    let stage = runtime_control_stage(driver_control_epoch(driver));
    if stage != 1 {
        return stage;
    }
    drain_worker_connections(storage, driver, now, O);
    return stage;
}

fn drain_worker_connections<D, O>(storage: ServerStorage&, driver: D&, now: i64) {
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        connection.draining = true;
        if connection.h2_active {
            h2_begin_drain(storage.http2, storage.http2.connections[index], now);
            continue;
        }
        if connection.h2_upgrading {
            h2_close_connection(storage.http2, connection, driver, storage.hooks, O);
            continue;
        }
        if connection.phase == ConnectionPhase.Tunnel {
            tunnel_close_connection(storage.tunnels, connection);
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            continue;
        }
        if connection.phase == ConnectionPhase.Free || connection.phase == ConnectionPhase.Executing
            || connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Closing {
            continue;
        }
        release_connection(connection);
        finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
    }
}

fn worker_connections_empty(connections: Connection[:]) -> bool {
    for &connection in connections {
        if connection.phase != ConnectionPhase.Free {
            return false;
        }
    }
    return true;
}
