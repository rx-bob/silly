namespace silly;

import std;

import src.http2.session.drain.lifecycle;
import src.http2.session.driver;
import src.server.core.server_loop;
import src.streaming.core.stream_driver;

const MANAGED_STREAM_DRAIN_MS: i64 = 30000;

enum StreamAdmission {
    Waiting,
    Accepting,
    Paused,
    Draining,
    Invalid,
}

struct StreamControl {
    channel: silly_transport::Descriptor,
    managed: bool,
    admission: StreamAdmission = StreamAdmission.Accepting,
    deadline: i64 = 0,
}

fn stream_admission_command(current: StreamAdmission, command: u8) -> StreamAdmission {
    if command == 'X' {
        return StreamAdmission.Draining;
    }
    if current == StreamAdmission.Waiting && command == 'G' {
        return StreamAdmission.Accepting;
    }
    if current == StreamAdmission.Accepting || current == StreamAdmission.Paused {
        if command == 'P' {
            return StreamAdmission.Paused;
        }
        if command == 'U' {
            return StreamAdmission.Accepting;
        }
    }
    if current == StreamAdmission.Paused && command == 'D' {
        return StreamAdmission.Draining;
    }
    return StreamAdmission.Invalid;
}

fn stream_admission_reply(control: silly_transport::Descriptor, reply: u8) -> bool {
    var byte: u8[1] = [reply];
    var result = silly_transport::write_parts(control, byte, "");
    while result.status == silly_transport::IoStatus.Interrupted {
        result = silly_transport::write_parts(control, byte, "");
    }
    return result.status == silly_transport::IoStatus.Ready && result.count == 1;
}

fn receive_stream_admission(control: silly_transport::Descriptor, current: StreamAdmission) -> StreamAdmission {
    var byte: u8[1] = [0];
    let result = silly_transport::read(control, byte);
    if result.status == silly_transport::IoStatus.Closed {
        return StreamAdmission.Draining;
    }
    if result.status == silly_transport::IoStatus.Interrupted || result.status == silly_transport::IoStatus.WouldBlock {
        return current;
    }
    if result.status != silly_transport::IoStatus.Ready || result.count != 1 {
        return StreamAdmission.Invalid;
    }
    let next = stream_admission_command(current, byte[0]);
    if next == StreamAdmission.Accepting && !stream_admission_reply(control, 'A') {
        return StreamAdmission.Invalid;
    }
    if next == StreamAdmission.Paused && !stream_admission_reply(control, 'Q') {
        return StreamAdmission.Invalid;
    }
    return next;
}

fn managed_drain_expired(now: i64, deadline: i64) -> bool {
    return now >= deadline;
}

fn managed_h1_finishes(phase: ConnectionPhase, producer: bool, prefix: bool) -> bool {
    return producer || prefix || phase == ConnectionPhase.Writing || phase == ConnectionPhase.Closing;
}

fn begin_managed_stream_drain<R, A, S, O>(storage: ServerStorage&, driver: StreamDriver<R, A, S> & , now: i64) {
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        if connection.phase == ConnectionPhase.Free {
            continue;
        }
        connection.draining = true;
        if connection.h2_active {
            h2_begin_drain(storage.http2, storage.http2.connections[index], now);
        } else if connection.h2_upgrading {
            h2_close_connection(storage.http2, connection, driver, storage.hooks, O);
        } else if connection.phase == ConnectionPhase.Tunnel {
            finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
            tunnel_close_connection(storage.tunnels, connection);
        } else {
            let slot .= driver.slots[index];
            if !managed_h1_finishes(connection.phase, slot.active, slot.start.prefix_pending) {
                finish_transfer(connection, driver, storage.hooks, TransferOutcome.Cancelled, O);
                release_connection(connection);
            }
        }
    }
}

fn managed_streams_remaining(connections: Connection[:]) -> bool {
    for connection in connections {
        if connection.phase != ConnectionPhase.Free {
            return true;
        }
    }
    return false;
}

fn stream_control_failure() -> ServerResult {
    return stream_loop_failure(ServerError.Wake, "worker admission channel failed");
}

fn stream_loop_failure(error: ServerError, message: const u8[:]) -> ServerResult {
    return ServerResult {
        ok: false,
        error: error,
        message: message,
        ..
    };
}
