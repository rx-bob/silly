namespace silly;

import src.http2.session.connection;
import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.core.server_loop;
import src.server.core.server_options;

fn prepare_poll(storage: ServerStorage&, listener: silly_transport::Descriptor, wake: silly_transport::Descriptor) {
    storage.fds[0] = listener.fd;
    storage.interests[0] = if available_connection(storage.connections) >= 0 {
        silly_transport::READ
    } else {
        0
    };
    storage.fds[1] = wake.fd;
    storage.interests[1] = silly_transport::READ;
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        connection.poll_generation = connection.generation;
        storage.fds[index + 2] = connection.socket.fd;
        storage.interests[index + 2] = match connection.phase {
            Free => {
                0
            },
            Handshake => {
                if connection.tls_want != 0 {
                    connection.tls_want
                } else {
                    silly_transport::READ
                }
            },
            Closing => {
                if connection.tls_want != 0 {
                    connection.tls_want
                } else {
                    silly_transport::WRITE
                }
            },
            Reading => {
                silly_transport::READ
            },
            ReadingBody => {
                silly_transport::READ
            },
            Continue => {
                silly_transport::WRITE
            },
            Writing => {
                silly_transport::WRITE
            },
            Executing => {
                if connection.staged_bytes - connection.staged_read < storage.staging.len / storage.connections.len {
                    silly_transport::READ
                } else {
                    0
                }
            },
        };
        if connection.h2_active {
            let session .= storage.http2.connections[index];
            storage.interests[index + 2] = if !session.failed && session.control_count < H2_CONTROL_CAP - 4 {
                silly_transport::READ
            } else {
                0
            };
            if h2_output_ready(storage.http2, session) {
                storage.interests[index + 2] |= silly_transport::WRITE;
            }
        }
        if connection.tls_session != 0 && connection.tls_want != 0
            && !(connection.tls_operation == 1 && connection.tls_want == silly_transport::READ
            && (connection.phase == ConnectionPhase.Writing || connection.phase == ConnectionPhase.Continue
            || connection.h2_active)) {
            storage.interests[index + 2] = connection.tls_want;
        }
    }
}

fn input_pending(connection: Connection&) -> bool {
    return (connection.tls_session != 0 && connection.tls_want == 0
        && (connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody)
        && silly_transport::silly_native_tls_pending(connection.tls_provider, connection.tls_session) > 0)
        || connection.stream_dispatch_pending && connection.phase == ConnectionPhase.ReadingBody
        || (!connection.h2_detecting
        && (connection.phase == ConnectionPhase.Reading || connection.phase == ConnectionPhase.ReadingBody)
        && connection.staged_read < connection.staged_bytes);
}

fn server_poll_timeout(storage: ServerStorage, options: ServerOptions) -> i32 {
    let clock = silly_transport::monotonic_ms();
    if clock.status != silly_transport::IoStatus.Ready {
        return 0;
    }
    return server_poll_deadline(storage, options, clock.count);
}

fn server_poll_deadline(storage: ServerStorage, options: ServerOptions, now: i64) -> i32 {
    if storage.service_pending {
        return 0;
    }
    var timeout: i64 = options.poll_timeout_ms;
    for index in storage.connections.len {
        let connection .= storage.connections[index];
        if connection.phase == ConnectionPhase.Free {
            continue;
        }
        if owner_input_pending(storage, index) || now < connection.active_ms {
            return 0;
        }
        timeout = min(timeout, connection_wait_ms(connection, options, now));
    }
    return timeout as i32;
}

fn owner_input_pending(storage: ServerStorage&, index: i64) -> bool {
    let connection .= storage.connections[index];
    if connection.h2_active {
        let session .= storage.http2.connections[index];
        if session.failed || session.control_count >= H2_CONTROL_CAP - 4
            || (connection.tls_operation == 2 && connection.tls_want != 0) {
            return false;
        }
    }
    return input_pending(connection);
}
