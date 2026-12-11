namespace silly;

import src.observability.status.counters;
import src.observability.status.snapshot;
import src.server.connection.connection;
import src.server.connection.connection_deadlines;
import src.server.connection.server_errors;
import src.server.core.server_loop;
import src.server.core.server_options;
import src.server.proxy_protocol.address;
import src.server.proxy_protocol.parser;
import src.server.proxy_protocol.types;
import src.transport.transport;

fn fail_proxy_header(storage: ServerStorage&, options: ServerOptions, connection: Connection&, error: i32) -> bool {
    status_failed_handshake(storage.hooks.status_source);
    handshake_failure(error_destination(options), "proxy_protocol", error);
    release_connection(connection);
    return false;
}

fn shift_staging_prefix(staging: u8[:], consumed: i64, total: i64) {
    let trailing = total - consumed;
    for i in trailing {
        staging[i] = staging[consumed + i];
    }
}

fn finish_proxy_header_tls(storage: ServerStorage&, options: ServerOptions, connection: Connection&,
    staging: u8[:], consumed: i64, now: i64) -> bool {
    let trailing = connection.staged_bytes - consumed;
    let tls_ctx = listener_tls_context_for(options, connection.listener_id);
    let session = if trailing > 0 {
        silly_transport::create_tls_session_buffered(connection.tls_provider, tls_ctx,
            connection.socket.fd, staging[consumed..connection.staged_bytes])
    } else {
        silly_transport::create_tls_session(connection.tls_provider, tls_ctx, connection.socket.fd)
    };
    connection.staged_bytes = 0;
    connection.staged_read = 0;
    if session == 0 {
        status_failed_handshake(storage.hooks.status_source);
        handshake_failure(error_destination(options), "session_create", 0);
        release_connection(connection);
        return false;
    }
    connection.tls_session = session;
    connection.phase = ConnectionPhase.Handshake;
    connection.active_ms = now;
    sync_connection_phase(connection, now);
    return true;
}

fn service_proxy_header(storage: ServerStorage&, options: ServerOptions, index: i64,
    staging: u8[:], now: i64) -> bool {
    let connection .= storage.connections[index];
    if !listener_proxy_protocol_enabled(options, connection.listener_id) {
        return fail_proxy_header(storage, options, connection, 0);
    }
    if connection.staged_bytes < staging.len {
        let io = silly_transport::read(connection.socket, staging[connection.staged_bytes..]);
        if io.status == silly_transport::IoStatus.Ready {
            connection.staged_bytes += io.count;
            connection.active_ms = now;
        } else if io.status != silly_transport::IoStatus.WouldBlock
            && io.status != silly_transport::IoStatus.Interrupted {
            return fail_proxy_header(storage, options, connection, io.error);
        } else if connection.staged_bytes == 0 {
            return false;
        }
    }
    let parsed = parse_proxy_header(staging[..connection.staged_bytes]);
    if parsed.status == ProxyParseStatus.NeedMore {
        if connection.staged_bytes >= staging.len {
            return fail_proxy_header(storage, options, connection, 0);
        }
        return false;
    }
    if parsed.status == ProxyParseStatus.Invalid {
        return fail_proxy_header(storage, options, connection, 0);
    }
    connection.actual_peer_addr = capture_os_peer(connection.socket);
    connection.client_addr = if parsed.command == ProxyCommand.Local
        || parsed.src.family == PeerFamily.Unspecified {
        connection.actual_peer_addr
    } else {
        parsed.src
    };
    connection.dst_addr = if parsed.command == ProxyCommand.Local
        || parsed.dst.family == PeerFamily.Unspecified {
        PeerAddress {
        }
    } else {
        parsed.dst
    };
    connection.endpoint_cache.peer_resolved = true;
    connection.endpoint_cache.client_addr = connection.client_addr;
    connection.endpoint_cache.actual_peer_addr = connection.actual_peer_addr;
    if connection.dst_addr.family != PeerFamily.Unspecified {
        connection.endpoint_cache.local_resolved = true;
        connection.endpoint_cache.dst_addr = connection.dst_addr;
    }
    if connection.tls_provider != 0 {
        return finish_proxy_header_tls(storage, options, connection, staging, parsed.consumed, now);
    }
    let trailing = connection.staged_bytes - parsed.consumed;
    if trailing > 0 {
        shift_staging_prefix(staging, parsed.consumed, connection.staged_bytes);
    }
    connection.staged_bytes = trailing;
    connection.staged_read = 0;
    connection.phase = ConnectionPhase.Reading;
    connection.active_ms = now;
    sync_connection_phase(connection, now);
    status_plain_setup(storage.hooks.status_source, now);
    return true;
}
