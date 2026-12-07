namespace silly;

import src.runtime.core.runtime_control;

fn worker_control_stage<D, O>(storage: ServerStorage&, driver: D&) -> i32 {
    let stage = runtime_control_stage(driver_control_epoch(driver));
    if stage != 1 {
        return stage;
    }
    drain_worker_connections(storage, driver, O);
    return stage;
}

fn drain_worker_connections<D, O>(storage: ServerStorage&, driver: D&) {
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        connection.draining = true;
        if connection.h2_active {
            h2_cancel_connection(storage.http2, index, driver, storage.hooks, O);
            release_connection(connection);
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
