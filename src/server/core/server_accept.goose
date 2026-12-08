namespace silly;

import std;

import src.observability.server_timing.timing;
import src.observability.status.counters;
import src.observability.status.snapshot;
import src.server.connection.connection;
import src.server.connection.server_errors;
import src.server.core.server_http2_options;
import src.server.core.server_options;

fn handshake_slot_available(connections: Connection[:], limit: i64) -> bool {
    var used: i64 = 0;
    for &connection in connections {
        if connection.phase == ConnectionPhase.Handshake {
            used += 1;
        }
    }
    return used < limit;
}

fn accept_connections(connections: Connection[:], listener: silly_transport::Descriptor,
    options: ServerOptions, now: i64, status: StatusSource? = null) -> silly_transport::IoResult {
    var accepted_count: i64 = 0;
    for attempt in options.accepts_per_turn {
        let index = available_connection(connections);
        if index < 0 {
            break;
        }
        let result = silly_transport::accept(listener);
        if result.status != silly_transport::IoStatus.Ready {
            return silly_transport::IoResult {
                status: result.status,
                error: result.error,
                count: accepted_count,
                ..
            };
        }
        accepted_count += 1;
        install_accepted_connection(connections, index, result.descriptor, options, now, status);
    }
    return silly_transport::IoResult {
        status: silly_transport::IoStatus.Ready,
        count: accepted_count,
        ..
    };
}

fn install_accepted_connection(connections: Connection[:], index: i64,
    descriptor: silly_transport::Descriptor, options: ServerOptions, now: i64, status: StatusSource?) {
    let provider = server_tls_provider(options);
    if provider != 0 && !handshake_slot_available(connections, options.handshakes_max) {
        status_failed_handshake(status);
        handshake_failure(error_destination(options), "capacity", 0);
        var excess = descriptor;
        silly_transport::close(excess);
        return;
    }
    var session: i64 = 0;
    if provider != 0 {
        session = silly_transport::silly_native_tls_create(provider, options.tls_context, descriptor.fd);
        if session == 0 {
            status_failed_handshake(status);
            handshake_failure(error_destination(options), "session_create", 0);
            var failed = descriptor;
            silly_transport::close(failed);
            return;
        }
    }
    let timing = connections[index].timing;
    reset_timing(timing);
    connections[index] = Connection {
        accepted_ms: now,
        h2_allowed: h2_listener(options.protocols),
        allow_h2c_upgrade: protocol_allow_h2c_upgrade(options.protocols),
        h2_detecting: h2_listener(options.protocols) && session == 0,
        http2_limits: protocol_http2_limits(options.protocols),
        tls_provider: provider,
        tls_session: session,
        socket: descriptor,
        generation: connections[index].generation + 1,
        phase: if session == 0 {
            ConnectionPhase.Reading
        } else {
            ConnectionPhase.Handshake
        },
        active_ms: now,
        ..
    };
    connections[index].timing = timing;
    if session == 0 {
        status_plain_setup(status, now);
    }
}
